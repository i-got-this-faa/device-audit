package telemetry

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

func batteryInfoBytes(caps, design, full, cycles uint32) []byte {
	b := make([]byte, batteryInformationSize)
	le := binary.LittleEndian
	le.PutUint32(b[0:], caps)
	b[4] = 1            // Technology: rechargeable
	copy(b[8:], "LION") // Chemistry, ignored
	le.PutUint32(b[12:], design)
	le.PutUint32(b[16:], full)
	le.PutUint32(b[20:], 2000) // DefaultAlert1, ignored
	le.PutUint32(b[24:], 1000) // DefaultAlert2, ignored
	le.PutUint32(b[28:], 0)    // CriticalBias, ignored
	le.PutUint32(b[32:], cycles)
	return b
}

func value(t *testing.T, m *contracts.MetricV2, unit string) float64 {
	t.Helper()
	if m == nil || m.Value == nil || m.Unit != unit || m.MissingReason != "" {
		t.Fatalf("metric = %+v, want known %s", m, unit)
	}
	return *m.Value
}

func missing(t *testing.T, m *contracts.MetricV2, unit, reason string) {
	t.Helper()
	if m == nil || m.Value != nil || m.Unit != unit || m.MissingReason != reason {
		t.Fatalf("metric = %+v, want null %s %s", m, unit, reason)
	}
}

func TestParseBatteryInformation(t *testing.T) {
	info, err := ParseBatteryInformation(batteryInfoBytes(BatterySystemBattery, 57000, 48450, 312))
	if err != nil {
		t.Fatal(err)
	}
	if info != (BatteryInformation{Capabilities: BatterySystemBattery, DesignedCapacity: 57000, FullChargedCapacity: 48450, CycleCount: 312}) {
		t.Fatalf("info = %+v", info)
	}
	if _, err := ParseBatteryInformation(make([]byte, 35)); err == nil {
		t.Fatal("truncated BATTERY_INFORMATION accepted")
	}
}

func TestBatteryCondition(t *testing.T) {
	b := BatteryCondition("battery-0", BatteryInformation{Capabilities: BatterySystemBattery, DesignedCapacity: 57000, FullChargedCapacity: 48450, CycleCount: 312})
	if value(t, b.DesignCapacity, "milliwatt_hours") != 57000 || value(t, b.FullChargeCapacity, "milliwatt_hours") != 48450 || value(t, b.CycleCount, "count") != 312 {
		t.Fatalf("battery = %+v", b)
	}
	if h, ok := b.BatteryHealthPercent(); !ok || h != 85 {
		t.Fatalf("health = %v %v", h, ok)
	}

	relative := BatteryCondition("battery-0", BatteryInformation{Capabilities: BatterySystemBattery | BatteryCapacityRelative, DesignedCapacity: 100, FullChargedCapacity: 90, CycleCount: 0})
	missing(t, relative.DesignCapacity, "milliwatt_hours", ReasonSensorUnavailable)
	missing(t, relative.FullChargeCapacity, "milliwatt_hours", ReasonSensorUnavailable)
	missing(t, relative.CycleCount, "count", ReasonSensorUnavailable)

	unknown := BatteryCondition("battery-0", BatteryInformation{Capabilities: BatterySystemBattery, DesignedCapacity: batteryUnknownCapacity, FullChargedCapacity: 2e7, CycleCount: 5})
	missing(t, unknown.DesignCapacity, "milliwatt_hours", ReasonSensorUnavailable)
	missing(t, unknown.FullChargeCapacity, "milliwatt_hours", ReasonCollectionError)

	if (BatteryInformation{Capabilities: BatterySystemBattery | BatteryIsShortTerm}).SystemBattery() ||
		(BatteryInformation{}).SystemBattery() || !(BatteryInformation{Capabilities: BatterySystemBattery}).SystemBattery() {
		t.Fatal("system battery classification wrong")
	}
}

func nvmeLog() []byte {
	b := make([]byte, NVMeHealthLogSize)
	le := binary.LittleEndian
	b[0] = 0                      // no critical warning
	le.PutUint16(b[1:], 310)      // 310 K
	b[3], b[4], b[5] = 100, 10, 3 // spare, threshold, used
	le.PutUint64(b[128:], 4211)   // power-on hours
	le.PutUint64(b[144:], 37)     // unsafe shutdowns
	le.PutUint64(b[160:], 0)      // media errors
	le.PutUint64(b[176:], 12)     // error log entries
	le.PutUint32(b[192:], 5)      // warning temp minutes
	le.PutUint32(b[196:], 1)      // critical temp minutes
	return b
}

func nvmeResponse(log []byte) []byte {
	b := NVMeHealthQuery()
	le := binary.LittleEndian
	le.PutUint32(b[0:], storageProtocolDescriptorSize)
	le.PutUint32(b[4:], storageProtocolDescriptorSize)
	copy(b[storageProtocolDescriptorSize:], log)
	return b
}

func TestParseNVMeHealthLog(t *testing.T) {
	h, err := ParseNVMeHealthLog(nvmeLog())
	if err != nil {
		t.Fatal(err)
	}
	if h.CompositeKelvin != 310 || h.AvailableSpare != 100 || h.AvailableSpareThresh != 10 || h.PercentageUsed != 3 ||
		h.PowerOnHours != (Uint128{Lo: 4211}) || h.UnsafeShutdowns != (Uint128{Lo: 37}) ||
		h.ErrorLogEntries != (Uint128{Lo: 12}) || h.WarningTempMinutes != 5 || h.CriticalTempMinutes != 1 || h.CriticalWarning != 0 {
		t.Fatalf("health = %+v", h)
	}
	if _, err := ParseNVMeHealthLog(make([]byte, 511)); err == nil {
		t.Fatal("truncated log accepted")
	}
}

func TestNVMeCriticalWarningBitmaskPreserved(t *testing.T) {
	for _, mask := range []uint8{0, 1 << 0, 1 << 1, 1 << 2, 1 << 3, 1 << 4, 0x1f} {
		log := nvmeLog()
		log[0] = mask
		s := StorageCondition(StorageProbe{Descriptor: descriptor(BusTypeNVMe), SeekPenalty: seek(false), NVMeResponse: nvmeResponse(log)})
		if s.FailurePredicted != nil {
			t.Fatalf("nvme must not populate failure_predicted: %+v", s.FailurePredicted)
		}
		if got := value(t, s.CriticalWarningFlags, "bitmask"); got != float64(mask) {
			t.Errorf("critical warning mask %d: got %v", mask, got)
		}
	}
}

func TestKelvinToCelsius(t *testing.T) {
	if c, ok := KelvinToCelsius(310); !ok || c < 36.84 || c > 36.86 {
		t.Fatalf("310 K = %v %v", c, ok)
	}
	if _, ok := KelvinToCelsius(0); ok {
		t.Fatal("0 K reported as a temperature")
	}
}

func TestNVMeBounds(t *testing.T) {
	log := nvmeLog()
	le := binary.LittleEndian
	le.PutUint16(log[1:], 500)    // 226.85 C, above the contract range
	log[3] = 101                  // spare above 100
	le.PutUint64(log[136:], 1)    // power-on hours high 64 bits set
	le.PutUint64(log[144:], 2e12) // unsafe shutdowns above range
	log[0] = 1 << 3               // read-only
	s := StorageCondition(StorageProbe{Descriptor: descriptor(BusTypeNVMe), SeekPenalty: seek(false), NVMeResponse: nvmeResponse(log)})
	missing(t, s.TemperatureC, "celsius", ReasonCollectionError)
	missing(t, s.AvailableSpare, "percent", ReasonCollectionError)
	missing(t, s.PowerOnHours, "hours", ReasonCollectionError)
	missing(t, s.UnsafeShutdowns, "count", ReasonCollectionError)
	if s.FailurePredicted != nil {
		t.Fatal("nvme must not emit failure_predicted")
	}
	if value(t, s.CriticalWarningFlags, "bitmask") != 8 {
		t.Fatal("read-only media bitmask not preserved")
	}
}

func TestParseNVMeHealthResponse(t *testing.T) {
	log, err := ParseNVMeHealthResponse(nvmeResponse(nvmeLog()))
	if err != nil || len(log) != NVMeHealthLogSize || binary.LittleEndian.Uint16(log[1:]) != 310 {
		t.Fatalf("log = %d bytes, %v", len(log), err)
	}
	bad := nvmeResponse(nvmeLog())
	binary.LittleEndian.PutUint32(bad[8+16:], 1000) // offset past the buffer
	if _, err := ParseNVMeHealthResponse(bad); err == nil {
		t.Fatal("out-of-bounds data offset accepted")
	}
	if _, err := ParseNVMeHealthResponse(NVMeHealthQuery()); err == nil {
		t.Fatal("unanswered query accepted")
	}
}

func smartTable(attrs map[uint8]uint64) []byte {
	b := make([]byte, 512)
	binary.LittleEndian.PutUint16(b, 0x0010)
	i := 0
	for id, raw := range attrs {
		e := b[2+i*smartAttributeSize:]
		e[0], e[3], e[4] = id, 100, 100
		for j := 0; j < 6; j++ {
			e[5+j] = byte(raw >> (8 * j))
		}
		i++
	}
	return b
}

func predict(flag uint32, vendor []byte) []byte {
	b := make([]byte, predictFailureSize)
	binary.LittleEndian.PutUint32(b, flag)
	copy(b[4:], vendor)
	return b
}

func descriptor(bus uint32) []byte {
	b := make([]byte, 64)
	binary.LittleEndian.PutUint32(b[0:], 1)
	binary.LittleEndian.PutUint32(b[4:], 64)
	binary.LittleEndian.PutUint32(b[storageDescriptorBusTypeOffset:], bus)
	return b
}

func seek(penalty bool) []byte {
	b := make([]byte, 12)
	binary.LittleEndian.PutUint32(b[0:], 12)
	binary.LittleEndian.PutUint32(b[4:], 12)
	if penalty {
		b[8] = 1
	}
	return b
}

func TestParseATASMARTAttributes(t *testing.T) {
	attrs, err := ParseATASMARTAttributes(smartTable(map[uint8]uint64{5: 8, 9: 0x0000_0001_0203, 197: 2, 198: 1, 192: 44, 194: 35}))
	if err != nil {
		t.Fatal(err)
	}
	if attrs[5] != 8 || attrs[9] != 0x10203 || attrs[197] != 2 || attrs[198] != 1 || attrs[192] != 44 || len(attrs) != 6 {
		t.Fatalf("attrs = %v", attrs)
	}
	full, _ := ParseATASMARTAttributes(smartTable(map[uint8]uint64{5: 0xFFFF_FFFF_FFFF}))
	if full[5] != 0xFFFF_FFFF_FFFF {
		t.Fatalf("48-bit raw = %x", full[5])
	}
	if _, err := ParseATASMARTAttributes(make([]byte, 361)); err == nil {
		t.Fatal("truncated table accepted")
	}
}

func TestStorageConditionSATA(t *testing.T) {
	s := StorageCondition(StorageProbe{Index: 1, Descriptor: descriptor(BusTypeSATA), SeekPenalty: seek(true),
		Predict: predict(1, smartTable(map[uint8]uint64{5: 8, 9: 21000, 197: 0xFFFF_FFFF_FFFF}))})
	if s.ID != "disk-1" || s.BusType != "sata" || s.MediaType != "hdd" {
		t.Fatalf("drive = %+v", s)
	}
	if value(t, s.FailurePredicted, "flag") != 1 || value(t, s.ReallocatedSectors, "count") != 8 || value(t, s.PowerOnHours, "hours") != 21000 {
		t.Fatalf("drive = %+v", s)
	}
	missing(t, s.PendingSectors, "count", ReasonCollectionError) // above 10^12
	missing(t, s.UncorrectableSectors, "count", ReasonSensorUnavailable)
	missing(t, s.UnsafeShutdowns, "count", ReasonSensorUnavailable)
	if s.PercentageUsed != nil || s.TemperatureC != nil {
		t.Fatal("NVMe counters attempted on SATA")
	}
}

func TestStorageConditionNVMe(t *testing.T) {
	s := StorageCondition(StorageProbe{Descriptor: descriptor(BusTypeNVMe), SeekPenalty: seek(false), NVMeResponse: nvmeResponse(nvmeLog())})
	if s.BusType != "nvme" || s.MediaType != "ssd" || s.FailurePredicted != nil ||
		value(t, s.CriticalWarningFlags, "bitmask") != 0 ||
		value(t, s.PercentageUsed, "percent") != 3 || value(t, s.PowerOnHours, "hours") != 4211 ||
		value(t, s.UnsafeShutdowns, "count") != 37 || value(t, s.MediaErrors, "count") != 0 ||
		value(t, s.ErrorLogEntries, "count") != 12 || value(t, s.WarningTemperatureMinutes, "minutes") != 5 ||
		value(t, s.CriticalTemperatureMinutes, "minutes") != 1 ||
		value(t, s.AvailableSpare, "percent") != 100 || value(t, s.AvailableSpareThreshold, "percent") != 10 {
		t.Fatalf("drive = %+v", s)
	}
	if c := value(t, s.TemperatureC, "celsius"); c < 36.8 || c > 36.9 {
		t.Fatalf("temperature = %v", c)
	}
	if s.ReallocatedSectors != nil {
		t.Fatal("ATA counter attempted on NVMe")
	}
}

func TestIOCTLFailure(t *testing.T) {
	for code, want := range map[uint32]string{
		win32ErrorAccessDenied:     ReasonPermissionDenied,
		win32ErrorInvalidFunction:  ReasonSensorUnavailable,
		win32ErrorNotSupported:     ReasonSensorUnavailable,
		win32ErrorInvalidParameter: ReasonSensorUnavailable,
		win32ErrorNoSuchDevice:     ReasonSensorUnavailable,
		31:                         ReasonCollectionError, // ERROR_GEN_FAILURE
	} {
		reason, detail := ClassifySensorError(IOCTLFailure(code, "nvme_health_log"))
		if reason != want || !strings.HasPrefix(detail, "nvme_health_log_") {
			t.Errorf("code %d: %s %s, want %s", code, reason, detail, want)
		}
	}
}

func TestConditionPermissionDenied(t *testing.T) {
	denied := IOCTLFailure(win32ErrorAccessDenied, "op")
	c, err := ConditionFromProbes(
		[]BatteryProbe{{Index: 0, Err: denied}},
		[]StorageProbe{
			{Index: 0, Descriptor: descriptor(BusTypeNVMe), SeekPenaltyErr: denied, NVMeErr: denied},
			{Index: 1, Descriptor: descriptor(BusTypeSATA), SeekPenalty: seek(false), PredictErr: denied},
			{Index: 2, OpenErr: denied},
		}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := c.Batteries[0]
	missing(t, b.DesignCapacity, "milliwatt_hours", ReasonPermissionDenied)
	missing(t, b.CycleCount, "count", ReasonPermissionDenied)
	nvme, sata, closed := c.Storage[0], c.Storage[1], c.Storage[2]
	if nvme.MediaType != "unknown" || nvme.BusType != "nvme" {
		t.Fatalf("nvme = %+v", nvme)
	}
	for _, m := range []*contracts.MetricV2{nvme.CriticalWarningFlags, nvme.PercentageUsed, nvme.MediaErrors, nvme.ErrorLogEntries, nvme.WarningTemperatureMinutes, nvme.CriticalTemperatureMinutes, sata.FailurePredicted, sata.ReallocatedSectors, closed.FailurePredicted} {
		if m == nil || m.Value != nil || m.MissingReason != ReasonPermissionDenied {
			t.Fatalf("metric = %+v, want permission_denied", m)
		}
	}
	if nvme.FailurePredicted != nil {
		t.Fatalf("nvme must not populate failure_predicted: %+v", nvme.FailurePredicted)
	}
	if closed.BusType != "unknown" || closed.MediaType != "unknown" {
		t.Fatalf("denied drive = %+v", closed)
	}
}

func TestConditionFromProbesValidates(t *testing.T) {
	c, err := ConditionFromProbes(
		[]BatteryProbe{
			{Index: 0, Info: batteryInfoBytes(BatterySystemBattery, 57000, 48450, 312)},
			{Index: 1, Info: batteryInfoBytes(BatterySystemBattery|BatteryIsShortTerm, 9000, 9000, 1)}, // UPS
		},
		[]StorageProbe{
			{Index: 0, Descriptor: descriptor(BusTypeNVMe), SeekPenalty: seek(false), NVMeResponse: nvmeResponse(nvmeLog())},
			{Index: 1, Descriptor: descriptor(BusTypeUSB), SeekPenalty: seek(true), PredictErr: IOCTLFailure(win32ErrorInvalidFunction, "predict_failure")},
			{Index: 2, DescriptorErr: errors.New("x"), SeekPenaltyErr: errors.New("x"), Predict: predict(0, nil)},
		}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Batteries) != 1 || c.Batteries[0].ID != "battery-0" || len(c.Storage) != 3 {
		t.Fatalf("condition = %+v", c)
	}
	missing(t, c.Storage[1].FailurePredicted, "flag", ReasonSensorUnavailable)
	if c.Storage[2].BusType != "unknown" || value(t, c.Storage[2].FailurePredicted, "flag") != 0 {
		t.Fatalf("unknown drive = %+v", c.Storage[2])
	}

	// The assembled block survives the telemetry v2 wire round trip.
	sample := SensorSample{CollectedAt: time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC), Sources: []SourceResult{
		{Source: SensorCPU, Readings: []SensorReading{{Metric: MetricCPUUtilization, Unit: UnitPercent, Value: f64(10)}}},
	}}
	payload, err := EndpointTelemetryV2(sample, "device-1", c, nil, nil)
	if err != nil || payload.Condition == nil {
		t.Fatalf("payload condition = %v, %v", payload.Condition, err)
	}
	encoded, _ := json.Marshal(payload)
	var decoded contracts.TelemetryV2
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := decoded.Validate(); err != nil || decoded.Condition == nil || len(decoded.Condition.Storage) != 3 {
		t.Fatalf("decoded = %s, %v", encoded, err)
	}
	for _, banned := range []string{"serial", "model", "PhysicalDrive", "firmware"} {
		if strings.Contains(string(encoded), banned) {
			t.Fatalf("payload carries %q: %s", banned, encoded)
		}
	}

	// An invalid block is dropped, not the sample.
	bad := &contracts.ConditionV1{SchemaVersion: "wrong"}
	payload, err = EndpointTelemetryV2(sample, "device-1", bad, nil, nil)
	if err != nil || payload.Condition != nil {
		t.Fatalf("invalid condition: %v, %v", payload.Condition, err)
	}

	empty, err := ConditionFromProbes(nil, nil, nil)
	if err != nil || empty.Batteries == nil || len(empty.Batteries) != 0 || empty.Storage == nil {
		t.Fatalf("no hardware = %+v, %v", empty, err)
	}
}

func TestConditionFromProbesBounds(t *testing.T) {
	var batteries []BatteryProbe
	var storage []StorageProbe
	for i := 0; i < 20; i++ {
		batteries = append(batteries, BatteryProbe{Index: i, Info: batteryInfoBytes(BatterySystemBattery, 1, 1, 1)})
		storage = append(storage, StorageProbe{Index: i, OpenErr: IOCTLFailure(win32ErrorAccessDenied, "disk_open")})
	}
	c, err := ConditionFromProbes(batteries, storage, nil)
	if err != nil || len(c.Batteries) != contracts.MaxConditionBatteriesV1 || len(c.Storage) != contracts.MaxConditionStorageV1 {
		t.Fatalf("bounded = %d/%d, %v", len(c.Batteries), len(c.Storage), err)
	}
}

func TestConditionReaderCachesAndBounds(t *testing.T) {
	now := time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)
	var reads atomic.Int32
	block, _ := ConditionFromProbes(nil, nil, nil)
	r := &ConditionReader{
		Read:     func(context.Context) (*contracts.ConditionV1, error) { reads.Add(1); return block, nil },
		Interval: 10 * time.Minute,
		Now:      func() time.Time { return now },
	}
	for i := 0; i < 3; i++ {
		if got, err := r.Current(context.Background()); err != nil || got != block {
			t.Fatalf("read %d = %v, %v", i, got, err)
		}
	}
	now = now.Add(10 * time.Minute)
	r.Current(context.Background())
	if reads.Load() != 2 {
		t.Fatalf("reads = %d, want 2", reads.Load())
	}

	release := make(chan struct{})
	slow := &ConditionReader{
		Read: func(ctx context.Context) (*contracts.ConditionV1, error) {
			<-release
			return block, nil
		},
		Deadline: 20 * time.Millisecond,
	}
	if got, err := slow.Current(context.Background()); got != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("slow read = %v, %v", got, err)
	}
	close(release)

	panics := &ConditionReader{Read: func(context.Context) (*contracts.ConditionV1, error) { panic("boom") }}
	if got, err := panics.Current(context.Background()); got != nil || err == nil {
		t.Fatalf("panicking read = %v, %v", got, err)
	}
	invalid := &ConditionReader{Read: func(context.Context) (*contracts.ConditionV1, error) {
		return &contracts.ConditionV1{SchemaVersion: "wrong"}, nil
	}}
	if got, err := invalid.Current(context.Background()); got != nil || err == nil {
		t.Fatalf("invalid read = %v, %v", got, err)
	}
	var none *ConditionReader
	if got, err := none.Current(context.Background()); got != nil || err != nil {
		t.Fatal("nil reader returned a block")
	}
}
