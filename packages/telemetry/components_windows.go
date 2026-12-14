//go:build windows

package telemetry

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
	"unsafe"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"golang.org/x/sys/windows"
)

const (
	batteryDeviceNameLevel      = 4 // BatteryDeviceName (UTF-16LE)
	batteryManufactureNameLevel = 6 // BatteryManufactureName (UTF-16LE)
	batteryStringBufBytes       = 512

	displayDeviceMirroringDriver = 0x00000008
	maxDisplayDevices            = 32
	maxGPUComponents             = 8
)

var (
	user32Components        = windows.NewLazySystemDLL("user32.dll")
	procEnumDisplayDevicesW = user32Components.NewProc("EnumDisplayDevicesW")
)

// displayDeviceW mirrors Win32 DISPLAY_DEVICEW (840 bytes, 4-byte aligned).
type displayDeviceW struct {
	cb           uint32
	deviceName   [32]uint16
	deviceString [128]uint16
	stateFlags   uint32
	deviceID     [128]uint16
	deviceKey    [128]uint16
}

// PlatformComponents reads hardware component catalog metadata using native
// Windows APIs only (no WMI or PowerShell): SMBIOS type 17 via RSMB for RAM,
// IOCTL_STORAGE_QUERY_PROPERTY for storage vendor/product, battery IOCTLs for
// battery manufacturer/name/year, and EnumDisplayDevicesW for GPU adapter name.
// Serial numbers, asset tags, battery unique IDs, and PCI IDs are never read
// or placed in part_number.
func PlatformComponents(ctx context.Context) ([]contracts.ComponentV2, error) {
	var out []contracts.ComponentV2
	appendComponent := func(c contracts.ComponentV2) {
		if len(out) < maxCollectedComponents {
			out = append(out, c)
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if table, err := readSMBIOSTable(); err == nil {
		if mems, err := ParseSMBIOSMemoryDevices(table); err == nil {
			for _, c := range ComponentsFromSMBIOSMemory(mems) {
				appendComponent(c)
			}
		}
	}

	for _, c := range collectWindowsStorageComponents(ctx) {
		appendComponent(c)
	}
	for _, c := range collectWindowsBatteryComponents(ctx) {
		appendComponent(c)
	}
	for _, c := range collectWindowsGPUComponents(ctx) {
		appendComponent(c)
	}
	return out, nil
}

func collectWindowsStorageComponents(ctx context.Context) []contracts.ComponentV2 {
	var out []contracts.ComponentV2
	for i := 0; i < maxPhysicalDrives; i++ {
		if ctx.Err() != nil {
			break
		}
		name, err := windows.UTF16PtrFromString(fmt.Sprintf(`\\.\PhysicalDrive%d`, i))
		if err != nil {
			continue
		}
		h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			continue
		}
		desc, err := deviceIoControl(h, ioctlStorageQueryProperty, propertyQuery(storageDeviceProperty), make([]byte, storageDescriptorBuf))
		windows.CloseHandle(h)
		if err != nil {
			continue
		}
		// Parse only VendorId, ProductId, RemovableMedia and BusType; serial
		// bytes in desc are never read and do not leave this function.
		info, err := ParseStorageDeviceIdentity(desc)
		clear(desc)
		if err != nil {
			continue
		}
		if c, ok := ComponentFromStorage(fmt.Sprintf("storage:disk-%d", i), info); ok {
			out = append(out, c)
		}
	}
	return out
}

func collectWindowsBatteryComponents(ctx context.Context) []contracts.ComponentV2 {
	paths, err := windows.CM_Get_Device_Interface_List("", &guidDeviceBattery, windows.CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
	if err != nil {
		return nil
	}
	now := time.Now().UTC()
	var out []contracts.ComponentV2
	for i, path := range paths {
		if i == maxBatteryInterfaces || ctx.Err() != nil {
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
		c, ok := readWindowsBatteryComponent(h, i, now)
		windows.CloseHandle(h)
		if ok {
			out = append(out, c)
		}
	}
	return out
}

func readWindowsBatteryComponent(h windows.Handle, index int, now time.Time) (contracts.ComponentV2, bool) {
	tagOut, err := deviceIoControl(h, ioctlBatteryQueryTag, make([]byte, 4), make([]byte, 4))
	if err != nil || len(tagOut) < 4 || binary.LittleEndian.Uint32(tagOut) == 0 {
		return contracts.ComponentV2{}, false
	}
	query := func(level uint32, bufSize int) ([]byte, error) {
		q := make([]byte, 12)
		copy(q, tagOut[:4])
		binary.LittleEndian.PutUint32(q[4:], level)
		return deviceIoControl(h, ioctlBatteryQueryInformation, q, make([]byte, bufSize))
	}
	infoBytes, err := query(batteryInformationLevel, batteryInformationSize)
	if err != nil {
		return contracts.ComponentV2{}, false
	}
	info, err := ParseBatteryInformation(infoBytes)
	if err != nil || !info.SystemBattery() {
		return contracts.ComponentV2{}, false
	}
	var mfg, devName string
	var year int
	if b, err := query(batteryManufactureNameLevel, batteryStringBufBytes); err == nil {
		mfg = decodeUTF16LE(b)
	}
	if b, err := query(batteryDeviceNameLevel, batteryStringBufBytes); err == nil {
		devName = decodeUTF16LE(b)
	}
	if date, err := query(batteryManufactureDateLevel, 4); err == nil && len(date) == 4 {
		year = int(binary.LittleEndian.Uint16(date[2:4]))
	}
	return ComponentFromBattery(fmt.Sprintf("battery:%d", index), mfg, devName, year, now)
}

func collectWindowsGPUComponents(ctx context.Context) []contracts.ComponentV2 {
	if err := procEnumDisplayDevicesW.Find(); err != nil {
		return nil
	}
	var out []contracts.ComponentV2
	seen := map[string]bool{}
	for i := uint32(0); i < maxDisplayDevices && len(out) < maxGPUComponents; i++ {
		if ctx.Err() != nil {
			break
		}
		var dev displayDeviceW
		dev.cb = uint32(unsafe.Sizeof(dev))
		r, _, _ := procEnumDisplayDevicesW.Call(0, uintptr(i), uintptr(unsafe.Pointer(&dev)), 0)
		if r == 0 {
			break
		}
		if dev.stateFlags&displayDeviceMirroringDriver != 0 {
			continue
		}
		adapter := strings.TrimSpace(windows.UTF16ToString(dev.deviceString[:]))
		if adapter == "" {
			continue
		}
		key := strings.ToLower(adapter)
		if seen[key] {
			continue
		}
		if c, ok := ComponentFromGPU(fmt.Sprintf("gpu:%d", len(out)), adapter); ok {
			seen[key] = true
			out = append(out, c)
		}
	}
	return out
}
