package telemetry

import (
	"context"
	"encoding/binary"
	"fmt"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"golang.org/x/sys/windows"
)

func PlatformHardwareIdentity(ctx context.Context) (contracts.HardwareIdentityV1, error) {
	table, _ := readSMBIOSTable()
	h := firmwareIdentity(table)
	clear(table)
	for i := 0; i < maxPhysicalDrives && ctx.Err() == nil; i++ {
		name, _ := windows.UTF16PtrFromString(fmt.Sprintf(`\\.\PhysicalDrive%d`, i))
		handle, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			if err != windows.ERROR_FILE_NOT_FOUND && err != windows.ERROR_PATH_NOT_FOUND {
				incomplete(&h, "storage")
			}
			continue
		}
		b, err := deviceIoControl(handle, ioctlStorageQueryProperty, propertyQuery(storageDeviceProperty), make([]byte, storageDescriptorBuf))
		windows.CloseHandle(handle)
		id := fmt.Sprintf("storage:disk-%d", i)
		part, parseErr := descriptorIdentity(id, b)
		clear(b)
		if err != nil || parseErr != nil {
			part = contracts.HardwarePart{ID: id, Type: "storage", Serial: unavailableSerial}
		}
		addPart(&h, part)
	}
	paths, err := windows.CM_Get_Device_Interface_List("", &guidDeviceBattery, windows.CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
	if err != nil || len(paths) > maxBatteryInterfaces {
		incomplete(&h, "battery")
	}
	for i, path := range paths {
		if i >= maxBatteryInterfaces || ctx.Err() != nil {
			break
		}
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			incomplete(&h, "battery")
			continue
		}
		handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			incomplete(&h, "battery")
			continue
		}
		collectBatteryIdentity(&h, handle, i)
		windows.CloseHandle(handle)
	}
	return h, ctx.Err()
}

func collectBatteryIdentity(h *contracts.HardwareIdentityV1, handle windows.Handle, i int) {
	const batterySerialNumberLevel = 8
	tag, err := deviceIoControl(handle, ioctlBatteryQueryTag, make([]byte, 4), make([]byte, 4))
	if err != nil || len(tag) != 4 || binary.LittleEndian.Uint32(tag) == 0 {
		incomplete(h, "battery")
		return
	}
	query := func(level uint32, size int) ([]byte, error) {
		q := make([]byte, 12)
		copy(q, tag)
		binary.LittleEndian.PutUint32(q[4:], level)
		return deviceIoControl(handle, ioctlBatteryQueryInformation, q, make([]byte, size))
	}
	b, err := query(batteryInformationLevel, batteryInformationSize)
	info, parseErr := ParseBatteryInformation(b)
	if err != nil || parseErr != nil {
		incomplete(h, "battery")
		return
	}
	if !info.SystemBattery() {
		return
	}
	maker, _ := query(batteryManufactureNameLevel, batteryStringBufBytes)
	model, _ := query(batteryDeviceNameLevel, batteryStringBufBytes)
	value, err := query(batterySerialNumberLevel, batteryStringBufBytes)
	serial := contracts.NewHardwareSerial(decodeUTF16LE(value))
	if err == windows.ERROR_ACCESS_DENIED {
		serial = unavailableSerial
	}
	addPart(h, contracts.HardwarePart{ID: fmt.Sprintf("battery:%d", i), Type: "battery", Manufacturer: decodeUTF16LE(maker), Model: decodeUTF16LE(model), Serial: serial})
}
