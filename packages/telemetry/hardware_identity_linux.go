package telemetry

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"golang.org/x/sys/unix"
)

const (
	identitySnapshot = "/run/device-audit/hardware-identity.json"
	// memorySnapshot holds the telemetry catalog entries for memory modules,
	// without serials. The kernel shows both only to root.
	memorySnapshot = "/run/device-audit/memory-components.json"
)

var errSnapshot = errors.New("hardware identity snapshot unavailable")

func sysSerial(path string) contracts.HardwareSerial {
	b, err := readBoundedFile(path, maxSysfsValueBytes)
	if err != nil && !os.IsNotExist(err) {
		return unavailableSerial
	}
	return contracts.NewHardwareSerial(string(b))
}

func linuxFirmware(root string) contracts.HardwareIdentityV1 {
	table, _ := readBoundedFile(filepath.Join(root, "firmware/dmi/tables/DMI"), maxDMITableBytes)
	h := firmwareIdentity(table)
	dir := filepath.Join(root, "class/dmi/id")
	for name, dst := range map[string]*contracts.HardwareSerial{"product_serial": &h.System.Serial, "board_serial": &h.System.BoardSerial, "chassis_serial": &h.System.ChassisSerial} {
		if dst.Value == nil {
			v := sysSerial(filepath.Join(dir, name))
			if v.Reason != "not_reported" || dst.Reason == "not_collected" {
				*dst = v
			}
		}
	}
	return h
}

// WriteHardwareIdentity publishes only the privileged portion. The service
// manager supplies the runtime directory and the process group.
func WriteHardwareIdentity() error {
	if os.Geteuid() != 0 {
		return errSnapshot
	}
	h := linuxFirmware("/sys")
	systemLabels(&h, "/sys")
	data, err := h.Canonical()
	if err != nil {
		return errSnapshot
	}
	memory, err := json.Marshal(collectLinuxMemory("/sys"))
	if err != nil {
		return errSnapshot
	}
	return errors.Join(publishSnapshot(memorySnapshot, memory), publishSnapshot(identitySnapshot, data))
}

func publishSnapshot(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".snapshot-*")
	if err != nil {
		return errSnapshot
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(data); err != nil || f.Chown(0, os.Getegid()) != nil || f.Chmod(0640) != nil || f.Sync() != nil || f.Close() != nil || os.Rename(f.Name(), path) != nil {
		return errSnapshot
	}
	return nil
}

func readSnapshot(path string) (contracts.HardwareIdentityV1, error) {
	b, err := readRootFile(path)
	if err != nil {
		return contracts.HardwareIdentityV1{}, err
	}
	return contracts.DecodeHardwareIdentityV1(b)
}

// readMemorySnapshot returns no modules when the snapshot is missing or not
// what the privileged command writes.
func readMemorySnapshot(path string) []contracts.ComponentV2 {
	b, err := readRootFile(path)
	if err != nil {
		return nil
	}
	return decodeMemorySnapshot(b)
}

func decodeMemorySnapshot(b []byte) []contracts.ComponentV2 {
	var modules []contracts.ComponentV2
	if json.Unmarshal(b, &modules) != nil || modules == nil || (contracts.InventoryV2{Components: modules}).Validate() != nil ||
		slices.ContainsFunc(modules, func(c contracts.ComponentV2) bool { return c.Type != "memory" }) {
		return nil
	}
	return modules
}

// readRootFile reads a small file that only root can change.
func readRootFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, errSnapshot
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&022 != 0 || st.Size() > contracts.MaxHardwareIdentityBytes {
		return nil, errSnapshot
	}
	b, err := io.ReadAll(io.LimitReader(f, contracts.MaxHardwareIdentityBytes+1))
	if err != nil {
		return nil, errSnapshot
	}
	return b, nil
}

func systemLabels(h *contracts.HardwareIdentityV1, root string) {
	if h.System.Manufacturer == "" {
		h.System.Manufacturer = identityText(readSysfsString(filepath.Join(root, "class/dmi/id/sys_vendor")))
	}
	if h.System.Model == "" {
		h.System.Model = identityText(readSysfsString(filepath.Join(root, "class/dmi/id/product_name")))
	}
}
func scsiSerial(path string) contracts.HardwareSerial {
	b, err := readBoundedFile(path, 4096)
	if os.IsNotExist(err) {
		return contracts.NewHardwareSerial("")
	}
	if err != nil || len(b) < 4 || b[1] != 0x80 {
		return unavailableSerial
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if n > len(b)-4 {
		return unavailableSerial
	}
	return contracts.NewHardwareSerial(strings.TrimRight(string(b[4:4+n]), "\x00"))
}

func PlatformHardwareIdentity(ctx context.Context) (contracts.HardwareIdentityV1, error) {
	return linuxHardwareIdentity(ctx, "/sys", identitySnapshot)
}
func linuxHardwareIdentity(ctx context.Context, root, snapshot string) (contracts.HardwareIdentityV1, error) {
	h, err := readSnapshot(snapshot)
	if err != nil {
		h = firmwareIdentity(nil)
	}
	systemLabels(&h, root)
	entries := func(dir, kind string) []os.DirEntry {
		items, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil && !os.IsNotExist(err) {
			incomplete(&h, kind)
		}
		return items
	}
	seen := map[string]bool{}
	for _, e := range entries("class/nvme", "storage") {
		dir := filepath.Join(root, "class/nvme", e.Name())
		id, ok := safeComponentID("storage", e.Name())
		if !ok {
			continue
		}
		info := StorageIdentity{Product: readSysfsString(filepath.Join(dir, "model")), PCIVendorID: readSysfsString(filepath.Join(dir, "device/vendor")), BusType: BusTypeNVMe}
		addPart(&h, storagePart(id, info, sysSerial(filepath.Join(dir, "serial"))))
		seen[e.Name()] = true
	}
	for _, e := range entries("block", "storage") {
		name := e.Name()
		if isVirtualBlockDevice(name) {
			continue
		}
		if m := nvmeNamespaceBlock.FindStringSubmatch(name); len(m) == 2 && seen[m[1]] {
			continue
		}
		dir := filepath.Join(root, "block", name)
		if readSysfsString(filepath.Join(dir, "removable")) == "1" {
			continue
		}
		id, ok := safeComponentID("storage", name)
		if !ok {
			continue
		}
		info := StorageIdentity{Vendor: readSysfsString(filepath.Join(dir, "device/vendor")), Product: readSysfsString(filepath.Join(dir, "device/model"))}
		serial := scsiSerial(filepath.Join(dir, "device/vpd_pg80"))
		if info.Vendor != "" || info.Product != "" || serial.Value != nil {
			addPart(&h, storagePart(id, info, serial))
		}
	}
	for _, e := range entries("class/power_supply", "battery") {
		dir := filepath.Join(root, "class/power_supply", e.Name())
		scope := readSysfsString(filepath.Join(dir, "scope"))
		if !strings.EqualFold(readSysfsString(filepath.Join(dir, "type")), "battery") || (scope != "" && !strings.EqualFold(scope, "system")) {
			continue
		}
		id, ok := safeComponentID("battery", e.Name())
		if !ok {
			continue
		}
		addPart(&h, contracts.HardwarePart{ID: id, Type: "battery", Manufacturer: readSysfsString(filepath.Join(dir, "manufacturer")), Model: readSysfsString(filepath.Join(dir, "model_name")), Serial: sysSerial(filepath.Join(dir, "serial_number"))})
	}
	return h, ctx.Err()
}
