//go:build windows

package telemetry

import (
	"encoding/binary"
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// readSMBIOS reads the raw SMBIOS table and the battery manufacture date.
// Only the BIOS, system and chassis strings are kept.
func readSMBIOS() (SMBIOSSystem, error) {
	table, err := readSMBIOSTable()
	if err != nil {
		return SMBIOSSystem{}, err
	}
	system, err := ParseSMBIOS(table)
	if err == nil {
		system.ComponentYear = batteryManufactureYear()
	}
	return system, err
}

// readSMBIOSTable reads the raw SMBIOS structure table through
// GetSystemFirmwareTable('RSMB').
func readSMBIOSTable() ([]byte, error) {
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemFirmwareTable")
	const rsmb = 'R'<<24 | 'S'<<16 | 'M'<<8 | 'B'
	size, _, _ := proc.Call(rsmb, 0, 0, 0)
	if size < 8 || size > 1<<20 {
		return nil, errors.New("SMBIOS table is unavailable")
	}
	buffer := make([]byte, size)
	if read, _, _ := proc.Call(rsmb, 0, uintptr(unsafe.Pointer(&buffer[0])), size); read != size {
		return nil, errors.New("SMBIOS table read failed")
	}
	// RawSMBIOSData: four version bytes, a DWORD length, then the table.
	length := binary.LittleEndian.Uint32(buffer[4:8])
	if uint64(length) > uint64(len(buffer)-8) {
		return nil, errSMBIOSTable
	}
	return buffer[8 : 8+length], nil
}

const batteryManufactureDateLevel = 5 // BatteryManufactureDate

// batteryManufactureYear returns the earliest BATTERY_MANUFACTURE_DATE year
// across present batteries, or 0 when none reports one.
func batteryManufactureYear() int {
	paths, err := windows.CM_Get_Device_Interface_List("", &guidDeviceBattery, windows.CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
	if err != nil {
		return 0
	}
	earliest := 0
	for i, path := range paths {
		if i == maxBatteryInterfaces {
			break
		}
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			continue
		}
		h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			continue
		}
		tag, err := deviceIoControl(h, ioctlBatteryQueryTag, make([]byte, 4), make([]byte, 4))
		if err == nil && len(tag) == 4 && binary.LittleEndian.Uint32(tag) != 0 {
			query := make([]byte, 12)
			copy(query, tag)
			binary.LittleEndian.PutUint32(query[4:], batteryManufactureDateLevel)
			// BATTERY_MANUFACTURE_DATE: Day, Month, then a USHORT Year.
			if date, err := deviceIoControl(h, ioctlBatteryQueryInformation, query, make([]byte, 4)); err == nil && len(date) == 4 {
				year := int(binary.LittleEndian.Uint16(date[2:]))
				if year != 0 && (earliest == 0 || year < earliest) {
					earliest = year
				}
			}
		}
		windows.CloseHandle(h)
	}
	return earliest
}
