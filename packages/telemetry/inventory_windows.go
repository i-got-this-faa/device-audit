//go:build windows

package telemetry

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"golang.org/x/sys/windows"
)

// Setup classes the inventory enumerates: GUID_DEVCLASS_DISPLAY and
// GUID_DEVCLASS_NET.
var (
	guidDevClassDisplay = windows.GUID{Data1: 0x4d36e968, Data2: 0xe325, Data3: 0x11ce,
		Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}}
	guidDevClassNet = windows.GUID{Data1: 0x4d36e972, Data2: 0xe325, Data3: 0x11ce,
		Data4: [8]byte{0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}}
)

const (
	batteryDeviceNameLevel = 4 // BatteryDeviceName
	batteryDeviceNameBuf   = 512
	maxSetupDevices        = 256
)

// PlatformInventory reads the hardware inventory with read-only calls: the
// SMBIOS table (GetSystemFirmwareTable), SetupAPI device descriptions,
// IOCTL_STORAGE_QUERY_PROPERTY on drives opened with zero access, and
// IOCTL_BATTERY_QUERY_INFORMATION. No shell, WMI or PowerShell is used. Each
// source fails on its own and only omits its components. A source not yet
// started when ctx ends is skipped, so a late result still carries what was
// read in time.
func PlatformInventory(ctx context.Context) (*contracts.InventoryV2, error) {
	var profile *contracts.HardwareProfileV1
	var components []contracts.ComponentV2
	if table, err := readSMBIOSTable(); err == nil {
		if system, err := ParseSMBIOS(table); err == nil {
			system.ComponentYear = batteryManufactureYear()
			profile = ProfileFromSMBIOS(system, time.Now())
		}
		if parts, err := ParseSMBIOSComponents(table); err == nil {
			components = append(components, ComponentsFromSMBIOS(parts)...)
		}
	}
	if ctx.Err() == nil {
		if devices, err := presentDevices(ctx, &guidDevClassDisplay); err == nil {
			components = append(components, PnPComponents(devices, ComponentGPU, "gpu", "PCI")...)
		}
	}
	if ctx.Err() == nil {
		if devices, err := presentDevices(ctx, &guidDevClassNet); err == nil {
			components = append(components, PnPComponents(devices, ComponentNetwork, "network", "PCI", "USB")...)
		}
	}
	if ctx.Err() == nil {
		components = append(components, storageComponents(ctx)...)
	}
	if ctx.Err() == nil {
		components = append(components, batteryComponents(ctx)...)
	}
	return InventoryFromHardware(profile, components), nil
}

// presentDevices lists the present devices of one setup class with their
// SPDRP_DEVICEDESC and SPDRP_ENUMERATOR_NAME. Instance IDs, hardware IDs and
// every other property are never read.
func presentDevices(ctx context.Context, class *windows.GUID) ([]PnPDevice, error) {
	set, err := windows.SetupDiGetClassDevsEx(class, "", 0, windows.DIGCF_PRESENT, 0, "")
	if err != nil {
		return nil, err
	}
	defer set.Close()
	var out []PnPDevice
	for i := 0; i < maxSetupDevices && ctx.Err() == nil; i++ {
		data, err := set.EnumDeviceInfo(i)
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			break
		}
		if err != nil {
			continue
		}
		out = append(out, PnPDevice{
			Description: deviceStringProperty(set, data, windows.SPDRP_DEVICEDESC),
			Enumerator:  deviceStringProperty(set, data, windows.SPDRP_ENUMERATOR_NAME),
		})
	}
	return out, nil
}

func deviceStringProperty(set windows.DevInfo, data *windows.DevInfoData, property windows.SPDRP) string {
	value, err := set.DeviceRegistryProperty(data, property)
	if err != nil {
		return ""
	}
	text, _ := value.(string)
	return text
}

// storageComponents returns disk-N for each \\.\PhysicalDriveN that opens
// with zero desired access, the same index the condition block uses. The
// model is the descriptor's vendor and product ID strings; its revision and
// serial number strings are never read, and the descriptor is discarded.
func storageComponents(ctx context.Context) []contracts.ComponentV2 {
	var out []contracts.ComponentV2
	for i := 0; i < maxPhysicalDrives && ctx.Err() == nil; i++ {
		name, err := windows.UTF16PtrFromString(fmt.Sprintf(`\\.\PhysicalDrive%d`, i))
		if err != nil {
			continue
		}
		h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			continue
		}
		descriptor, err := deviceIoControl(h, ioctlStorageQueryProperty, propertyQuery(storageDeviceProperty), make([]byte, storageDescriptorBuf))
		windows.CloseHandle(h)
		if err != nil {
			continue
		}
		out = append(out, contracts.ComponentV2{ID: fmt.Sprintf("disk-%d", i), Type: ComponentStorage, Model: StorageModel(descriptor)})
	}
	return out
}

// batteryComponents returns battery-N for each present system battery whose
// BatteryDeviceName is not empty. N is the interface enumeration index, the
// same index the condition block uses, and non-system or short-term
// batteries are left out as they are there. The unique ID and serial number
// levels are never queried.
func batteryComponents(ctx context.Context) []contracts.ComponentV2 {
	paths, err := windows.CM_Get_Device_Interface_List("", &guidDeviceBattery, windows.CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
	if err != nil {
		return nil
	}
	var out []contracts.ComponentV2
	for i, path := range paths {
		if i == maxBatteryInterfaces || ctx.Err() != nil {
			break
		}
		if model := batteryModel(path); model != "" {
			out = append(out, contracts.ComponentV2{ID: fmt.Sprintf("battery-%d", i), Type: ComponentBattery, Model: model})
		}
	}
	return out
}

func batteryModel(path string) string {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	tag, err := deviceIoControl(h, ioctlBatteryQueryTag, make([]byte, 4), make([]byte, 4))
	if err != nil || len(tag) < 4 || binary.LittleEndian.Uint32(tag) == 0 {
		return ""
	}
	// BATTERY_QUERY_INFORMATION: BatteryTag, InformationLevel, AtRate.
	query := func(level uint32) []byte {
		q := make([]byte, 12)
		copy(q, tag[:4])
		binary.LittleEndian.PutUint32(q[4:], level)
		return q
	}
	raw, err := deviceIoControl(h, ioctlBatteryQueryInformation, query(batteryInformationLevel), make([]byte, batteryInformationSize))
	if err != nil {
		return ""
	}
	if info, err := ParseBatteryInformation(raw); err != nil || !info.SystemBattery() {
		return ""
	}
	device, err := deviceIoControl(h, ioctlBatteryQueryInformation, query(batteryDeviceNameLevel), make([]byte, batteryDeviceNameBuf))
	if err != nil {
		return ""
	}
	return BatteryDeviceName(device)
}
