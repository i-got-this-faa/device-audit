package telemetry

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	// storageHealthSnapshot holds the drive health that WriteStorageHealth
	// publishes. The kernel answers SMART and NVMe log requests only for root.
	storageHealthSnapshot = "/run/device-audit/storage-health.json"
	// storageHealthMaxAge drops a snapshot when the hourly refresh stopped.
	storageHealthMaxAge = 3 * time.Hour
)

var scsiDiskName = regexp.MustCompile(`^sd[a-z]+$`)

// linuxDrive is an internal NVMe or SATA drive. ID is its inventory ID.
type linuxDrive struct {
	ID, Name, Bus, Media string
}

// linuxDrives lists NVMe controllers and SATA disks. SAS, USB and virtual
// drives are left out: no supported command reads their health here.
func linuxDrives(root string) []linuxDrive {
	var out []linuxDrive
	add := func(name, bus, media string) {
		if id, ok := safeComponentID("storage", name); ok && len(out) < contracts.MaxConditionStorageV1 {
			out = append(out, linuxDrive{ID: id, Name: name, Bus: bus, Media: media})
		}
	}
	for _, name := range sortedDirNames(filepath.Join(root, "class/nvme")) {
		if readSysfsString(filepath.Join(root, "class/nvme", name, "transport")) == "pcie" {
			add(name, "nvme", "ssd")
		}
	}
	for _, name := range sortedDirNames(filepath.Join(root, "block")) {
		dir := filepath.Join(root, "block", name)
		// The kernel's ATA layer names every disk's vendor "ATA". A USB
		// adapter can pass that name on, so check the bus path as well.
		if !scsiDiskName.MatchString(name) || readSysfsString(filepath.Join(dir, "device/vendor")) != "ATA" {
			continue
		}
		if path, err := filepath.EvalSymlinks(dir); err != nil || strings.Contains(path, "/usb") {
			continue
		}
		media := "unknown"
		switch readSysfsString(filepath.Join(dir, "queue/rotational")) {
		case "0":
			media = "ssd"
		case "1":
			media = "hdd"
		}
		add(name, "sata", media)
	}
	return out
}

func (d linuxDrive) condition() contracts.StorageConditionV1 {
	return contracts.StorageConditionV1{ID: d.ID, MediaType: d.Media, BusType: d.Bus}
}

func (d linuxDrive) unreadable(reason string) contracts.StorageConditionV1 {
	s := d.condition()
	if d.Bus == "nvme" {
		nvmeNull(&s, reason)
	} else {
		ataNull(&s, reason)
	}
	return s
}

// linuxBatteries reads system batteries from sysfs, which needs no privileges.
// Batteries report energy in microwatt-hours or charge in microampere-hours;
// charge is converted with the design voltage.
func linuxBatteries(root string) []contracts.BatteryConditionV1 {
	out := []contracts.BatteryConditionV1{}
	for _, name := range sortedDirNames(filepath.Join(root, "class/power_supply")) {
		dir := filepath.Join(root, "class/power_supply", name)
		scope := readSysfsString(filepath.Join(dir, "scope"))
		if !strings.EqualFold(readSysfsString(filepath.Join(dir, "type")), "battery") || (scope != "" && !strings.EqualFold(scope, "system")) ||
			readSysfsString(filepath.Join(dir, "present")) == "0" {
			continue
		}
		id, ok := safeComponentID("battery", name)
		if !ok || len(out) == contracts.MaxConditionBatteriesV1 {
			continue
		}
		read := func(file string) float64 {
			v, err := strconv.ParseFloat(readSysfsString(filepath.Join(dir, file)), 64)
			if err != nil {
				return 0
			}
			return v
		}
		capacity := func(suffix string) *contracts.MetricV2 {
			mwh := read("energy_"+suffix) / 1e3
			if mwh <= 0 {
				mwh = read("charge_"+suffix) * read("voltage_min_design") / 1e9
			}
			if mwh <= 0 {
				return nullMetric(unitMilliwattHours, ReasonSensorUnavailable)
			}
			return boundedMetric(mwh, unitMilliwattHours, 0, 1e7)
		}
		battery := contracts.BatteryConditionV1{ID: id, DesignCapacity: capacity("full_design"), FullChargeCapacity: capacity("full")}
		// Many batteries report zero when they do not count cycles.
		if cycles := read("cycle_count"); cycles > 0 {
			battery.CycleCount = boundedMetric(cycles, unitCount, 0, 1e6)
		} else {
			battery.CycleCount = nullMetric(unitCount, ReasonSensorUnavailable)
		}
		out = append(out, battery)
	}
	return out
}

func linuxCondition(root string, health []contracts.StorageConditionV1) (*contracts.ConditionV1, error) {
	c := &contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version, Batteries: linuxBatteries(root), Storage: []contracts.StorageConditionV1{}}
	known := map[string]contracts.StorageConditionV1{}
	for _, s := range health {
		known[s.ID] = s
	}
	for _, d := range linuxDrives(root) {
		s, ok := known[d.ID]
		if !ok || s.BusType != d.Bus {
			s = d.unreadable(ReasonPermissionDenied)
		}
		c.Storage = append(c.Storage, s)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func decodeStorageHealth(b []byte) []contracts.StorageConditionV1 {
	var drives []contracts.StorageConditionV1
	if json.Unmarshal(b, &drives) != nil || drives == nil ||
		(contracts.ConditionV1{SchemaVersion: contracts.ConditionV1Version, Batteries: []contracts.BatteryConditionV1{}, Storage: drives}).Validate() != nil {
		return nil
	}
	return drives
}

// freshReading also refuses a time in the future: after the clock steps back,
// the age of such a reading is unknown.
func freshReading(at, now time.Time) bool {
	age := now.Sub(at)
	return age >= 0 && age <= storageHealthMaxAge
}

func readStorageHealth(path string, now time.Time) []contracts.StorageConditionV1 {
	if st, err := os.Lstat(path); err != nil || !freshReading(st.ModTime(), now) {
		return nil
	}
	b, err := readRootFile(path)
	if err != nil {
		return nil
	}
	return decodeStorageHealth(b)
}

// PlatformCondition reads battery wear from sysfs and drive health from the
// snapshot that WriteStorageHealth publishes. udisks2 supplies NVMe drives that
// no fresh snapshot covers. Drives that neither covers are listed with
// permission_denied counters.
func PlatformCondition(ctx context.Context) (*contracts.ConditionV1, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	health := readStorageHealth(storageHealthSnapshot, time.Now())
	if slices.ContainsFunc(linuxDrives("/sys"), func(d linuxDrive) bool {
		return d.Bus == "nvme" && !slices.ContainsFunc(health, func(s contracts.StorageConditionV1) bool { return s.ID == d.ID })
	}) {
		// The snapshot comes last, so it wins for a drive that both cover.
		health = append(udisksHealth(ctx, "/sys"), health...)
	}
	return linuxCondition("/sys", health)
}
