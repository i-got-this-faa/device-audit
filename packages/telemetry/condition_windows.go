//go:build windows

package telemetry

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"golang.org/x/sys/windows"
)

// GUID_DEVCLASS_BATTERY, which is also GUID_DEVICE_BATTERY, the battery
// device interface class.
var guidDeviceBattery = windows.GUID{Data1: 0x72631e54, Data2: 0x78a4, Data3: 0x11d0,
	Data4: [8]byte{0xbc, 0xf7, 0x00, 0xaa, 0x00, 0xb7, 0xb3, 0x2a}}

// IOCTL codes, CTL_CODE(device, function, METHOD_BUFFERED, access).
const (
	ioctlBatteryQueryTag         = 0x00294040 // FILE_DEVICE_BATTERY, 0x10, FILE_READ_ACCESS
	ioctlBatteryQueryInformation = 0x00294044 // FILE_DEVICE_BATTERY, 0x11, FILE_READ_ACCESS
	ioctlStorageQueryProperty    = 0x002D1400 // IOCTL_STORAGE_BASE, 0x500, FILE_ANY_ACCESS
	ioctlStoragePredictFailure   = 0x002D1100 // IOCTL_STORAGE_BASE, 0x440, FILE_ANY_ACCESS

	storageDeviceProperty            = 0
	storageDeviceSeekPenaltyProperty = 7
	batteryInformationLevel          = 0 // BatteryInformation

	maxPhysicalDrives    = 16
	maxBatteryInterfaces = 8
	storageDescriptorBuf = 1024
)

// PlatformCondition reads battery and storage condition with read-only
// IOCTLs, then counts OS-reported memory errors in the System log. No shell,
// WMI or PowerShell is used. A drive or battery the service account may not
// query is kept with permission_denied counters. Only a failed battery
// enumeration fails the whole read, because an empty battery list would then
// claim the device has none. A failed memory error query nulls only its own
// counter; the memory query runs last under a deadline that leaves room for
// the battery and storage block to be returned.
func PlatformCondition(ctx context.Context) (*contracts.ConditionV1, error) {
	batteries, err := probeBatteries(ctx)
	if err != nil {
		return nil, err
	}
	storage, err := probeStorage(ctx)
	if err != nil {
		return nil, err
	}
	memory := probeMemoryErrors(ctx)
	return ConditionFromProbes(batteries, storage, &memory)
}

func win32Code(err error) uint32 {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return uint32(errno)
	}
	return 0xFFFFFFFF
}

func deviceIoControl(h windows.Handle, code uint32, in, out []byte) ([]byte, error) {
	var inPtr *byte
	if len(in) > 0 {
		inPtr = &in[0]
	}
	var n uint32
	if err := windows.DeviceIoControl(h, code, inPtr, uint32(len(in)), &out[0], uint32(len(out)), &n, nil); err != nil {
		return nil, err
	}
	if int(n) > len(out) {
		return nil, errors.New("telemetry: IOCTL returned more bytes than its buffer")
	}
	return out[:n], nil
}

// probeBatteries lists present battery interfaces through CfgMgr32 (the
// SetupAPI configuration manager) and reads each one's BATTERY_INFORMATION.
// A slot whose tag is BATTERY_TAG_INVALID holds no battery and is skipped.
func probeBatteries(ctx context.Context) ([]BatteryProbe, error) {
	paths, err := windows.CM_Get_Device_Interface_List("", &guidDeviceBattery, windows.CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
	// x/sys reports a successful but empty list as this error. A desktop or
	// a VM without a battery device has no battery to report.
	if errors.Is(err, windows.ERROR_NO_SUCH_DEVICE_INTERFACE) {
		return nil, nil
	}
	if err != nil {
		return nil, sensorErr(errors.New("telemetry: battery interface enumeration failed"), "battery_enumeration_failed")
	}
	var out []BatteryProbe
	for i, path := range paths {
		if i == maxBatteryInterfaces {
			break
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		probe, present := probeBattery(i, path)
		if present {
			out = append(out, probe)
		}
	}
	return out, nil
}

func probeBattery(index int, path string) (BatteryProbe, bool) {
	probe := BatteryProbe{Index: index}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return probe, false
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		code := win32Code(err)
		if code == win32ErrorFileNotFound || code == win32ErrorNoSuchDevice {
			return probe, false
		}
		probe.Err = IOCTLFailure(code, "battery_open")
		return probe, true
	}
	defer windows.CloseHandle(h)
	wait := make([]byte, 4) // timeout 0: do not wait for a battery to appear
	tagOut, err := deviceIoControl(h, ioctlBatteryQueryTag, wait, make([]byte, 4))
	if err != nil {
		code := win32Code(err)
		if code == win32ErrorFileNotFound || code == win32ErrorNoSuchDevice {
			return probe, false
		}
		probe.Err = IOCTLFailure(code, "battery_tag")
		return probe, true
	}
	if len(tagOut) < 4 || binary.LittleEndian.Uint32(tagOut) == 0 {
		return probe, false
	}
	// BATTERY_QUERY_INFORMATION: BatteryTag, InformationLevel, AtRate.
	query := make([]byte, 12)
	copy(query, tagOut[:4])
	binary.LittleEndian.PutUint32(query[4:], batteryInformationLevel)
	info, err := deviceIoControl(h, ioctlBatteryQueryInformation, query, make([]byte, batteryInformationSize))
	if err != nil {
		probe.Err = IOCTLFailure(win32Code(err), "battery_information")
		return probe, true
	}
	probe.Info = info
	return probe, true
}

// probeStorage opens \\.\PhysicalDrive0..15 with zero desired access, which
// permits query IOCTLs and no reads or writes. Drives that do not exist or
// cannot be opened for another reason are skipped; gaps in the numbering are
// normal after removals, so every index is tried.
func probeStorage(ctx context.Context) ([]StorageProbe, error) {
	var out []StorageProbe
	for i := 0; i < maxPhysicalDrives; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name, err := windows.UTF16PtrFromString(fmt.Sprintf(`\\.\PhysicalDrive%d`, i))
		if err != nil {
			continue
		}
		h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			if code := win32Code(err); code == win32ErrorAccessDenied {
				out = append(out, StorageProbe{Index: i, OpenErr: IOCTLFailure(code, "disk_open")})
			}
			continue
		}
		out = append(out, probeDrive(i, h))
		windows.CloseHandle(h)
	}
	return out, nil
}

func propertyQuery(id uint32) []byte {
	q := make([]byte, 12) // STORAGE_PROPERTY_QUERY, PropertyStandardQuery
	binary.LittleEndian.PutUint32(q, id)
	return q
}

func probeDrive(index int, h windows.Handle) StorageProbe {
	p := StorageProbe{Index: index}
	var err error
	p.Descriptor, err = deviceIoControl(h, ioctlStorageQueryProperty, propertyQuery(storageDeviceProperty), make([]byte, storageDescriptorBuf))
	if err != nil {
		p.DescriptorErr = IOCTLFailure(win32Code(err), "storage_descriptor")
	} else {
		// Keep only the fixed header through BusType. The vendor, product,
		// revision and serial strings that follow never leave this function.
		p.Descriptor = append([]byte(nil), p.Descriptor[:min(len(p.Descriptor), storageDescriptorBusTypeOffset+4)]...)
	}
	p.SeekPenalty, err = deviceIoControl(h, ioctlStorageQueryProperty, propertyQuery(storageDeviceSeekPenaltyProperty), make([]byte, 12))
	if err != nil {
		p.SeekPenaltyErr = IOCTLFailure(win32Code(err), "seek_penalty")
	}
	if StorageBus(p.Descriptor, p.DescriptorErr) == "nvme" {
		buf := NVMeHealthQuery()
		p.NVMeResponse, err = deviceIoControl(h, ioctlStorageQueryProperty, buf, buf)
		if err != nil {
			p.NVMeErr = IOCTLFailure(win32Code(err), "nvme_health_log")
		}
		return p
	}
	p.Predict, err = deviceIoControl(h, ioctlStoragePredictFailure, nil, make([]byte, predictFailureSize))
	if err != nil {
		p.PredictErr = IOCTLFailure(win32Code(err), "predict_failure")
	}
	return p
}
