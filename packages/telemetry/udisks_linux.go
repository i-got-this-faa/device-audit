package telemetry

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	udisksName    = "org.freedesktop.UDisks2"
	udisksDrive   = udisksName + ".Drive"
	udisksNVMe    = udisksName + ".NVMe.Controller"
	udisksTimeout = 2 * time.Second // Leaves the condition reader time to report the batteries.
)

// udisksWarnings is the critical warning byte in bit order, as udisks names it.
var udisksWarnings = []string{"spare", "temperature", "degraded", "readonly", "volatile_mem", "pmr_readonly"}

// udisksHealth reads NVMe health from the udisks2 service, which most desktops
// already run as root and which answers any user. It serves agents installed
// without the root command. It never starts the service, and it returns nil
// when the service is absent.
func udisksHealth(ctx context.Context, root string) []contracts.StorageConditionV1 {
	ctx, cancel := context.WithTimeout(ctx, udisksTimeout)
	defer cancel()
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return nil
	}
	defer conn.Close()
	var objects map[dbus.ObjectPath]map[string]map[string]dbus.Variant
	if conn.Object(udisksName, "/org/freedesktop/UDisks2").
		CallWithContext(ctx, "org.freedesktop.DBus.ObjectManager.GetManagedObjects", dbus.FlagNoAutoStart).Store(&objects) != nil {
		return nil
	}
	var out []contracts.StorageConditionV1
	for _, d := range linuxDrives(root) {
		path, ok := udisksNVMeDrive(objects, root, d)
		if !ok {
			continue
		}
		var attributes map[string]dbus.Variant
		if conn.Object(udisksName, path).CallWithContext(ctx, udisksNVMe+".SmartGetAttributes", dbus.FlagNoAutoStart, map[string]dbus.Variant{}).Store(&attributes) != nil {
			continue
		}
		if h, ok := udisksNVMeHealth(objects[path][udisksNVMe], attributes, time.Now()); ok {
			s := d.condition()
			h.apply(&s)
			out = append(out, s)
		}
	}
	return out
}

// udisksNVMeDrive finds a controller's udisks object by serial number. Block
// device names do not work: a namespace can belong to a subsystem instead of a
// controller. Two drives with one serial number match neither.
func udisksNVMeDrive(objects map[dbus.ObjectPath]map[string]map[string]dbus.Variant, root string, d linuxDrive) (found dbus.ObjectPath, ok bool) {
	serial := readSysfsString(filepath.Join(root, "class/nvme", d.Name, "serial"))
	if d.Bus != "nvme" || serial == "" {
		return "", false
	}
	for path, interfaces := range objects {
		reported, _ := interfaces[udisksDrive]["Serial"].Value().(string)
		if _, isNVMe := interfaces[udisksNVMe]; !isNVMe || strings.TrimSpace(reported) != serial {
			continue
		}
		if ok {
			return "", false
		}
		found, ok = path, true
	}
	return found, ok
}

// udisksNVMeHealth converts the cached log page. It reports false when a field
// is missing or udisks stopped refreshing it, so a gap never reads as healthy.
func udisksNVMeHealth(properties, attributes map[string]dbus.Variant, now time.Time) (NVMeHealth, bool) {
	complete := true
	h := NVMeHealth{
		CompositeKelvin:      field[uint16](properties, "SmartTemperature", &complete),
		AvailableSpare:       field[uint8](attributes, "avail_spare", &complete),
		AvailableSpareThresh: field[uint8](attributes, "spare_thresh", &complete),
		PercentageUsed:       field[uint8](attributes, "percent_used", &complete),
		PowerOnHours:         Uint128{Lo: field[uint64](properties, "SmartPowerOnHours", &complete)},
		UnsafeShutdowns:      Uint128{Lo: field[uint64](attributes, "unsafe_shutdowns", &complete)},
		MediaErrors:          Uint128{Lo: field[uint64](attributes, "media_errors", &complete)},
		ErrorLogEntries:      Uint128{Lo: field[uint64](attributes, "num_err_log_entries", &complete)},
		WarningTempMinutes:   field[uint32](attributes, "warning_temp_time", &complete),
		CriticalTempMinutes:  field[uint32](attributes, "critical_temp_time", &complete),
	}
	for _, name := range field[[]string](properties, "SmartCriticalWarning", &complete) {
		bit := slices.Index(udisksWarnings, name)
		if bit < 0 {
			return NVMeHealth{}, false
		}
		h.CriticalWarning |= 1 << bit
	}
	updated := time.Unix(int64(field[uint64](properties, "SmartUpdated", &complete)), 0)
	return h, complete && freshReading(updated, now)
}

func field[T any](values map[string]dbus.Variant, name string, complete *bool) T {
	v, ok := values[name].Value().(T)
	*complete = *complete && ok
	return v
}
