package telemetry

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// Component condition parsers (condition.v1). Every function here decodes a
// byte buffer that a Windows IOCTL returned, so it runs and is tested on every
// platform. None of them reads or returns a serial number, model string,
// firmware revision or device path: the buffers that carry those are parsed
// only at the fixed offsets named below.

// Condition metric units fixed by condition.v1.
const (
	unitMilliwattHours = "milliwatt_hours"
	unitCount          = "count"
	unitFlag           = "flag"
	unitBitmask        = "bitmask"
	unitHours          = "hours"
	unitMinutes        = "minutes"
)

// Win32 error codes that IOCTL failures are classified by. They are plain
// numbers so the classification is testable off Windows.
const (
	win32ErrorFileNotFound     = 2
	win32ErrorAccessDenied     = 5
	win32ErrorInvalidFunction  = 1
	win32ErrorNotReady         = 21
	win32ErrorNotSupported     = 50
	win32ErrorInvalidParameter = 87
	win32ErrorNoSuchDevice     = 433
	win32ErrorDeviceNotConn    = 1167
)

// IOCTLFailure classifies a failed DeviceIoControl or CreateFile call. Access
// denied becomes a permission denial; an unsupported request becomes an
// unavailable sensor; anything else is a collection error. The detail is the
// fixed operation word plus a fixed suffix, never provider text.
func IOCTLFailure(code uint32, op string) error {
	switch code {
	case win32ErrorAccessDenied:
		return sensorErr(ErrPermissionDenied, op+"_access_denied")
	case win32ErrorInvalidFunction, win32ErrorNotSupported, win32ErrorInvalidParameter:
		return sensorErr(ErrSensorUnavailable, op+"_unsupported")
	case win32ErrorFileNotFound, win32ErrorNoSuchDevice, win32ErrorDeviceNotConn, win32ErrorNotReady:
		return sensorErr(ErrSensorUnavailable, op+"_device_absent")
	default:
		return sensorErr(fmt.Errorf("telemetry: %s failed with win32 error %d", op, code), op+"_failed")
	}
}

// conditionReason maps a classified error to a condition.v1 missing reason.
func conditionReason(err error) string {
	reason, _ := ClassifySensorError(err)
	return reason
}

func knownMetric(v float64, unit string) *contracts.MetricV2 {
	return &contracts.MetricV2{Value: &v, Unit: unit}
}

func nullMetric(unit, reason string) *contracts.MetricV2 {
	return &contracts.MetricV2{Unit: unit, MissingReason: reason}
}

// boundedMetric returns a known value inside [min, max], or a collection
// error for a value a provider should not have produced.
func boundedMetric(v float64, unit string, min, max float64) *contracts.MetricV2 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < min || v > max {
		return nullMetric(unit, ReasonCollectionError)
	}
	return knownMetric(v, unit)
}

// ---------------------------------------------------------------------------
// Battery: IOCTL_BATTERY_QUERY_INFORMATION, level BatteryInformation.

// BATTERY_INFORMATION Capabilities bits.
const (
	BatterySystemBattery    = 0x80000000
	BatteryCapacityRelative = 0x40000000
	BatteryIsShortTerm      = 0x20000000
	batteryUnknownCapacity  = 0xFFFFFFFF
	// batteryInformationSize is sizeof(BATTERY_INFORMATION).
	batteryInformationSize = 36
)

// BatteryInformation holds the BATTERY_INFORMATION fields condition.v1 uses.
// Chemistry and alert levels are not kept.
type BatteryInformation struct {
	Capabilities        uint32
	DesignedCapacity    uint32
	FullChargedCapacity uint32
	CycleCount          uint32
}

// ParseBatteryInformation decodes BATTERY_INFORMATION:
// Capabilities@0, Technology@4, Reserved[3]@5, Chemistry[4]@8,
// DesignedCapacity@12, FullChargedCapacity@16, DefaultAlert1@20,
// DefaultAlert2@24, CriticalBias@28, CycleCount@32.
func ParseBatteryInformation(b []byte) (BatteryInformation, error) {
	if len(b) < batteryInformationSize {
		return BatteryInformation{}, sensorErr(errors.New("telemetry: battery information truncated"), "battery_information_truncated")
	}
	le := binary.LittleEndian
	return BatteryInformation{
		Capabilities:        le.Uint32(b[0:]),
		DesignedCapacity:    le.Uint32(b[12:]),
		FullChargedCapacity: le.Uint32(b[16:]),
		CycleCount:          le.Uint32(b[32:]),
	}, nil
}

// SystemBattery reports whether the battery powers this system. A UPS or
// other short-term battery is not a device component and is not reported.
func (b BatteryInformation) SystemBattery() bool {
	return b.Capabilities&BatterySystemBattery != 0 && b.Capabilities&BatteryIsShortTerm == 0
}

// BatteryCondition converts one battery's information into condition.v1.
// Relative capacities are not milliwatt-hours, so both capacities are null
// when the battery reports them. An unknown or zero capacity and a zero cycle
// count, which many batteries report when they do not count cycles, are
// sensor_unavailable rather than zero.
func BatteryCondition(id string, info BatteryInformation) contracts.BatteryConditionV1 {
	out := contracts.BatteryConditionV1{ID: id}
	capacity := func(v uint32) *contracts.MetricV2 {
		if info.Capabilities&BatteryCapacityRelative != 0 || v == 0 || v == batteryUnknownCapacity {
			return nullMetric(unitMilliwattHours, ReasonSensorUnavailable)
		}
		return boundedMetric(float64(v), unitMilliwattHours, 0, 1e7)
	}
	out.DesignCapacity = capacity(info.DesignedCapacity)
	out.FullChargeCapacity = capacity(info.FullChargedCapacity)
	if info.CycleCount == 0 || info.CycleCount == batteryUnknownCapacity {
		out.CycleCount = nullMetric(unitCount, ReasonSensorUnavailable)
	} else {
		out.CycleCount = boundedMetric(float64(info.CycleCount), unitCount, 0, 1e6)
	}
	return out
}

// BatteryConditionFailure is a battery that exists but could not be read.
func BatteryConditionFailure(id string, err error) contracts.BatteryConditionV1 {
	reason := conditionReason(err)
	return contracts.BatteryConditionV1{
		ID:                 id,
		DesignCapacity:     nullMetric(unitMilliwattHours, reason),
		FullChargeCapacity: nullMetric(unitMilliwattHours, reason),
		CycleCount:         nullMetric(unitCount, reason),
	}
}

// ---------------------------------------------------------------------------
// Storage: IOCTL_STORAGE_QUERY_PROPERTY and IOCTL_STORAGE_PREDICT_FAILURE.

// STORAGE_BUS_TYPE values.
const (
	BusTypeUnknown = 0x00
	BusTypeATAPI   = 0x02
	BusTypeATA     = 0x03
	BusTypeUSB     = 0x07
	BusTypeSAS     = 0x0A
	BusTypeSATA    = 0x0B
	BusTypeNVMe    = 0x11
)

// storageDescriptorBusTypeOffset is offsetof(STORAGE_DEVICE_DESCRIPTOR, BusType).
const storageDescriptorBusTypeOffset = 28

// ParseStorageBusType reads only BusType from STORAGE_DEVICE_DESCRIPTOR:
// Version@0, Size@4, DeviceType@8, DeviceTypeModifier@9, RemovableMedia@10,
// CommandQueueing@11, VendorIdOffset@12, ProductIdOffset@16,
// ProductRevisionOffset@20, SerialNumberOffset@24, BusType@28. The vendor,
// product, revision and serial strings the offsets point at are never read.
func ParseStorageBusType(b []byte) (uint32, error) {
	if len(b) < storageDescriptorBusTypeOffset+4 {
		return 0, sensorErr(errors.New("telemetry: storage descriptor truncated"), "storage_descriptor_truncated")
	}
	if size := binary.LittleEndian.Uint32(b[4:]); size < storageDescriptorBusTypeOffset+4 {
		return 0, sensorErr(errors.New("telemetry: storage descriptor too small"), "storage_descriptor_truncated")
	}
	return binary.LittleEndian.Uint32(b[storageDescriptorBusTypeOffset:]), nil
}

// StorageBusName maps STORAGE_BUS_TYPE to condition.v1. ATA covers SATA
// controllers in legacy IDE mode; both speak the ATA command set and SMART.
func StorageBusName(bus uint32) string {
	switch bus {
	case BusTypeNVMe:
		return "nvme"
	case BusTypeSATA, BusTypeATA:
		return "sata"
	case BusTypeSAS:
		return "sas"
	case BusTypeUSB:
		return "usb"
	case BusTypeUnknown:
		return "unknown"
	}
	return "other"
}

// ParseSeekPenalty decodes DEVICE_SEEK_PENALTY_DESCRIPTOR: Version@0, Size@4,
// IncursSeekPenalty@8.
func ParseSeekPenalty(b []byte) (bool, error) {
	if len(b) < 9 || binary.LittleEndian.Uint32(b[4:]) < 9 {
		return false, sensorErr(errors.New("telemetry: seek penalty descriptor truncated"), "seek_penalty_truncated")
	}
	return b[8] != 0, nil
}

// STORAGE_PROTOCOL_SPECIFIC_DATA request for the NVMe SMART / Health
// Information log page.
const (
	storagePropertyQueryHeader    = 8  // offsetof(STORAGE_PROPERTY_QUERY, AdditionalParameters)
	storageProtocolSpecificSize   = 40 // sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA)
	storageProtocolDescriptorSize = 8 + storageProtocolSpecificSize
	storageDeviceProtocolSpecific = 50 // StorageDeviceProtocolSpecificProperty
	protocolTypeNVMe              = 3
	nvmeDataTypeLogPage           = 2
	nvmeLogPageHealthInfo         = 0x02
	NVMeHealthLogSize             = 512
	// NVMeHealthQuerySize is the in/out buffer for the health log request.
	NVMeHealthQuerySize = storagePropertyQueryHeader + storageProtocolSpecificSize + NVMeHealthLogSize
)

// NVMeHealthQuery builds the STORAGE_PROPERTY_QUERY input for log page 02h.
func NVMeHealthQuery() []byte {
	b := make([]byte, NVMeHealthQuerySize)
	le := binary.LittleEndian
	le.PutUint32(b[0:], storageDeviceProtocolSpecific) // PropertyId
	le.PutUint32(b[4:], 0)                             // PropertyStandardQuery
	p := b[storagePropertyQueryHeader:]
	le.PutUint32(p[0:], protocolTypeNVMe)             // ProtocolType
	le.PutUint32(p[4:], nvmeDataTypeLogPage)          // DataType
	le.PutUint32(p[8:], nvmeLogPageHealthInfo)        // ProtocolDataRequestValue
	le.PutUint32(p[12:], 0)                           // ProtocolDataRequestSubValue
	le.PutUint32(p[16:], storageProtocolSpecificSize) // ProtocolDataOffset
	le.PutUint32(p[20:], NVMeHealthLogSize)           // ProtocolDataLength
	return b
}

// ParseNVMeHealthResponse checks the STORAGE_PROTOCOL_DATA_DESCRIPTOR the
// driver wrote over the query buffer and returns the 512-byte log. The data
// offset is relative to the ProtocolSpecificData member at byte 8.
func ParseNVMeHealthResponse(b []byte) ([]byte, error) {
	truncated := sensorErr(errors.New("telemetry: NVMe protocol response malformed"), "nvme_response_malformed")
	if len(b) < storageProtocolDescriptorSize {
		return nil, truncated
	}
	le := binary.LittleEndian
	if le.Uint32(b[0:]) != storageProtocolDescriptorSize || le.Uint32(b[4:]) != storageProtocolDescriptorSize {
		return nil, truncated
	}
	p := b[8:]
	offset, length := uint64(le.Uint32(p[16:])), uint64(le.Uint32(p[20:]))
	if offset < storageProtocolSpecificSize || length < NVMeHealthLogSize || 8+offset+NVMeHealthLogSize > uint64(len(b)) {
		return nil, truncated
	}
	start := 8 + offset
	return b[start : start+NVMeHealthLogSize], nil
}

// NVMeHealth holds the SMART / Health Information fields condition.v1 uses.
// 128-bit counters are kept as low 64 bits plus a flag for any high bit.
type NVMeHealth struct {
	CriticalWarning      uint8
	CompositeKelvin      uint16
	AvailableSpare       uint8
	AvailableSpareThresh uint8
	PercentageUsed       uint8
	PowerOnHours         Uint128
	UnsafeShutdowns      Uint128
	MediaErrors          Uint128
	ErrorLogEntries      Uint128
	WarningTempMinutes   uint32
	CriticalTempMinutes  uint32
}

// Uint128 is a little-endian NVMe 128-bit counter.
type Uint128 struct{ Lo, Hi uint64 }

func readUint128(b []byte) Uint128 {
	return Uint128{Lo: binary.LittleEndian.Uint64(b), Hi: binary.LittleEndian.Uint64(b[8:])}
}

// ParseNVMeHealthLog decodes log page 02h: Critical Warning@0, Composite
// Temperature@1 (u16 kelvin), Available Spare@3, Available Spare
// Threshold@4, Percentage Used@5, Power On Hours@128, Unsafe Shutdowns@144,
// Media and Data Integrity Errors@160, Number of Error Information Log
// Entries@176, Warning Composite Temperature Time@192, Critical Composite
// Temperature Time@196.
func ParseNVMeHealthLog(b []byte) (NVMeHealth, error) {
	if len(b) < NVMeHealthLogSize {
		return NVMeHealth{}, sensorErr(errors.New("telemetry: NVMe health log truncated"), "nvme_log_truncated")
	}
	le := binary.LittleEndian
	return NVMeHealth{
		CriticalWarning:      b[0],
		CompositeKelvin:      le.Uint16(b[1:]),
		AvailableSpare:       b[3],
		AvailableSpareThresh: b[4],
		PercentageUsed:       b[5],
		PowerOnHours:         readUint128(b[128:]),
		UnsafeShutdowns:      readUint128(b[144:]),
		MediaErrors:          readUint128(b[160:]),
		ErrorLogEntries:      readUint128(b[176:]),
		WarningTempMinutes:   le.Uint32(b[192:]),
		CriticalTempMinutes:  le.Uint32(b[196:]),
	}, nil
}

// KelvinToCelsius converts an NVMe temperature. Zero kelvin means the
// controller does not report a temperature.
func KelvinToCelsius(k uint16) (float64, bool) {
	if k == 0 {
		return 0, false
	}
	return float64(k) - 273.15, true
}

func counter128(v Uint128, unit string, max float64) *contracts.MetricV2 {
	if v.Hi != 0 {
		return nullMetric(unit, ReasonCollectionError)
	}
	return boundedMetric(float64(v.Lo), unit, 0, max)
}

func percentByte(v uint8, max float64) *contracts.MetricV2 {
	return boundedMetric(float64(v), UnitPercent, 0, max)
}

// apply fills the NVMe counters. Values outside the condition.v1 ranges are
// collection errors, never clamped.
func (h NVMeHealth) apply(s *contracts.StorageConditionV1) {
	s.CriticalWarningFlags = boundedMetric(float64(h.CriticalWarning), unitBitmask, 0, 255)
	if c, ok := KelvinToCelsius(h.CompositeKelvin); ok {
		s.TemperatureC = boundedMetric(c, UnitCelsius, -40, 150)
	} else {
		s.TemperatureC = nullMetric(UnitCelsius, ReasonSensorUnavailable)
	}
	s.AvailableSpare = percentByte(h.AvailableSpare, 100)
	s.AvailableSpareThreshold = percentByte(h.AvailableSpareThresh, 100)
	s.PercentageUsed = percentByte(h.PercentageUsed, 255)
	s.PowerOnHours = counter128(h.PowerOnHours, unitHours, 1e7)
	s.UnsafeShutdowns = counter128(h.UnsafeShutdowns, unitCount, 1e12)
	s.MediaErrors = counter128(h.MediaErrors, unitCount, 1e15)
	s.ErrorLogEntries = counter128(h.ErrorLogEntries, unitCount, 1e15)
	s.WarningTemperatureMinutes = boundedMetric(float64(h.WarningTempMinutes), unitMinutes, 0, math.MaxUint32)
	s.CriticalTemperatureMinutes = boundedMetric(float64(h.CriticalTempMinutes), unitMinutes, 0, math.MaxUint32)
}

func nvmeNull(s *contracts.StorageConditionV1, reason string) {
	s.CriticalWarningFlags = nullMetric(unitBitmask, reason)
	s.TemperatureC = nullMetric(UnitCelsius, reason)
	s.AvailableSpare = nullMetric(UnitPercent, reason)
	s.AvailableSpareThreshold = nullMetric(UnitPercent, reason)
	s.PercentageUsed = nullMetric(UnitPercent, reason)
	s.PowerOnHours = nullMetric(unitHours, reason)
	s.UnsafeShutdowns = nullMetric(unitCount, reason)
	s.MediaErrors = nullMetric(unitCount, reason)
	s.ErrorLogEntries = nullMetric(unitCount, reason)
	s.WarningTemperatureMinutes = nullMetric(unitMinutes, reason)
	s.CriticalTemperatureMinutes = nullMetric(unitMinutes, reason)
}

// STORAGE_PREDICT_FAILURE: PredictFailure (ULONG) then 512 vendor bytes,
// which on ATA drives are the SMART READ DATA attribute table.
const predictFailureSize = 4 + 512

// ParsePredictFailure decodes STORAGE_PREDICT_FAILURE.
func ParsePredictFailure(b []byte) (bool, []byte, error) {
	if len(b) < predictFailureSize {
		return false, nil, sensorErr(errors.New("telemetry: predict failure truncated"), "predict_failure_truncated")
	}
	return binary.LittleEndian.Uint32(b) != 0, b[4:predictFailureSize], nil
}

// ATA SMART attribute IDs condition.v1 reads.
const (
	smartReallocatedSectors = 5
	smartPowerOnHours       = 9
	smartPowerOffRetract    = 192
	smartPendingSectors     = 197
	smartUncorrectable      = 198
	smartAttributeEntries   = 30
	smartAttributeSize      = 12
)

// ParseATASMARTAttributes decodes the SMART attribute table: a 2-byte
// revision, then 30 entries of id(1), flags(2), current(1), worst(1), raw(6),
// reserved(1). It returns each non-zero ID's 48-bit raw value. A table with
// no attributes, which drivers return when they do not pass SMART data
// through, is an empty map.
func ParseATASMARTAttributes(b []byte) (map[uint8]uint64, error) {
	if len(b) < 2+smartAttributeEntries*smartAttributeSize {
		return nil, sensorErr(errors.New("telemetry: SMART attribute table truncated"), "smart_table_truncated")
	}
	out := map[uint8]uint64{}
	for i := 0; i < smartAttributeEntries; i++ {
		e := b[2+i*smartAttributeSize:]
		id := e[0]
		if id == 0 {
			continue
		}
		if _, dup := out[id]; dup {
			continue
		}
		var raw uint64
		for j := 5; j >= 0; j-- {
			raw = raw<<8 | uint64(e[5+j])
		}
		out[id] = raw
	}
	return out, nil
}

// applyATA fills failure_predicted and the SMART raw counters. Raw values
// outside the condition.v1 range, such as vendor-packed power-on fields, are
// collection errors.
func applyATA(s *contracts.StorageConditionV1, predicted bool, vendor []byte) {
	if predicted {
		s.FailurePredicted = knownMetric(1, unitFlag)
	} else {
		s.FailurePredicted = knownMetric(0, unitFlag)
	}
	attrs, err := ParseATASMARTAttributes(vendor)
	if err != nil {
		attrs = map[uint8]uint64{}
	}
	field := func(id uint8, unit string, max float64) *contracts.MetricV2 {
		raw, ok := attrs[id]
		if !ok {
			return nullMetric(unit, ReasonSensorUnavailable)
		}
		return boundedMetric(float64(raw), unit, 0, max)
	}
	s.ReallocatedSectors = field(smartReallocatedSectors, unitCount, 1e12)
	s.PowerOnHours = field(smartPowerOnHours, unitHours, 1e7)
	s.PendingSectors = field(smartPendingSectors, unitCount, 1e12)
	s.UncorrectableSectors = field(smartUncorrectable, unitCount, 1e12)
	s.UnsafeShutdowns = field(smartPowerOffRetract, unitCount, 1e12)
}

func ataNull(s *contracts.StorageConditionV1, reason string) {
	s.FailurePredicted = nullMetric(unitFlag, reason)
	s.ReallocatedSectors = nullMetric(unitCount, reason)
	s.PowerOnHours = nullMetric(unitHours, reason)
	s.PendingSectors = nullMetric(unitCount, reason)
	s.UncorrectableSectors = nullMetric(unitCount, reason)
	s.UnsafeShutdowns = nullMetric(unitCount, reason)
}
