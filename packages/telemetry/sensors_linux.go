//go:build linux

package telemetry

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// PlatformSensorSources returns Linux /proc and /sys sensor sources for CPU,
// memory, root filesystem disk usage, battery charge, and thermal zones.
// Sources without a Linux provider return sensor_unavailable explicitly.
func PlatformSensorSources() []SensorSource {
	sources := SensorSourceSpecs()
	for i := range sources {
		switch sources[i].Name {
		case SensorCPU:
			sources[i].Metrics = []MetricSpec{{MetricCPUUtilization, UnitPercent, "Linux:/proc/stat (250 ms delta)"}}
			sources[i].Read = readLinuxCPU
		case SensorMemory:
			sources[i].Metrics = []MetricSpec{{MetricMemoryUsed, UnitPercent, "Linux:/proc/meminfo (MemTotal - MemAvailable) / MemTotal"}}
			sources[i].Read = readLinuxMemory
		case SensorDisk:
			sources[i].Metrics = []MetricSpec{{MetricVolumeUsed, UnitPercent, "Linux:statfs (/)"}}
			sources[i].Read = readLinuxDisk
		case SensorBattery:
			sources[i].Metrics = []MetricSpec{{MetricBatteryCharge, UnitPercent, "Linux:/sys/class/power_supply/BAT*/capacity"}}
			sources[i].Read = readLinuxBattery
		case SensorThermal:
			// No throttle metric: Linux exposes cooling-device states and
			// throttle event counts, not the ACPI passive limit percentage
			// that thermal_throttle_percent is defined by.
			sources[i].Metrics = []MetricSpec{{MetricACPIZoneTemperature, UnitCelsius, "Linux:/sys/class/thermal/thermal_zone*/temp"}}
			sources[i].Read = readLinuxThermal
		default:
			sources[i].Read = func(context.Context) ([]SensorReading, error) {
				return nil, sensorErr(ErrSensorUnavailable, "platform_not_selected")
			}
		}
	}
	return sources
}

func readLinuxCPU(ctx context.Context) ([]SensorReading, error) {
	first, err := readProcStat()
	if err != nil {
		return nil, err
	}
	timer := time.NewTimer(resourceRateWindow)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
	}
	second, err := readProcStat()
	if err != nil {
		return nil, err
	}
	return CPUReadings(first, second)
}

func readProcStat() (SystemTimes, error) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return SystemTimes{}, err
	}
	return parseLinuxProcStat(string(data))
}

func parseLinuxProcStat(text string) (SystemTimes, error) {
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "cpu" {
			continue
		}
		var vals [8]uint64
		n := min(len(fields)-1, len(vals))
		for i := range n {
			v, err := strconv.ParseUint(fields[i+1], 10, 64)
			if err != nil {
				return SystemTimes{}, sensorErr(err, "proc_stat_parse")
			}
			vals[i] = v
		}
		// user + nice, system + irq + softirq + steal, idle + iowait.
		// CPUReadings expects Kernel to include Idle (matching Win32 GetSystemTimes).
		user := vals[0] + vals[1]
		idle := vals[3] + vals[4]
		kernel := vals[2] + vals[5] + vals[6] + vals[7] + idle
		return SystemTimes{Idle: idle, Kernel: kernel, User: user}, nil
	}
	return SystemTimes{}, sensorErr(ErrSensorUnavailable, "proc_stat_missing")
}

func readLinuxMemory(context.Context) ([]SensorReading, error) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return nil, err
	}
	total, avail, err := parseProcMeminfo(string(data))
	if err != nil {
		return nil, err
	}
	return MemoryReadings(total, avail)
}

func parseProcMeminfo(text string) (total, avail uint64, err error) {
	var free uint64
	var hasAvail, hasFree bool
	for _, line := range strings.Split(text, "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		kb, perr := strconv.ParseUint(fields[0], 10, 64)
		if perr != nil {
			continue
		}
		switch key {
		case "MemTotal":
			total = kb * 1024
		case "MemAvailable":
			avail = kb * 1024
			hasAvail = true
		case "MemFree":
			free = kb * 1024
			hasFree = true
		}
	}
	if total == 0 {
		return 0, 0, sensorErr(ErrSensorUnavailable, "memory_total_zero")
	}
	if !hasAvail {
		if !hasFree {
			return 0, 0, sensorErr(ErrSensorUnavailable, "memory_avail_missing")
		}
		avail = free
	}
	return total, avail, nil
}

func readLinuxDisk(context.Context) ([]SensorReading, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err != nil {
		return nil, err
	}
	bsize := uint64(st.Bsize)
	total := st.Blocks * bsize
	free := st.Bfree * bsize
	return DiskReadings([]VolumeSpace{{Root: "/", Total: total, Free: free}})
}

func readLinuxBattery(context.Context) ([]SensorReading, error) {
	paths, _ := filepath.Glob("/sys/class/power_supply/BAT*/capacity")
	sort.Strings(paths)
	if len(paths) == 0 {
		return nil, sensorErr(ErrSensorNotApplicable, "no_battery")
	}
	out := make([]SensorReading, 0, min(len(paths), MaxReadingsPerSource))
	for i, path := range paths {
		if i >= MaxReadingsPerSource {
			break
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(string(data)), 64)
		if err != nil || v < 0 || v > 100 {
			continue
		}
		val := v
		out = append(out, SensorReading{
			Metric:   MetricBatteryCharge,
			Instance: fmt.Sprintf("battery-%d", i),
			Value:    &val,
		})
	}
	if len(out) == 0 {
		return nil, sensorErr(ErrSensorUnavailable, "battery_unreadable")
	}
	return out, nil
}

func readLinuxThermal(context.Context) ([]SensorReading, error) {
	paths, _ := filepath.Glob("/sys/class/thermal/thermal_zone*/temp")
	sort.Strings(paths)
	if len(paths) == 0 {
		return nil, sensorErr(ErrSensorUnavailable, "no_thermal_zones")
	}
	out := make([]SensorReading, 0, min(len(paths), MaxReadingsPerSource))
	for i, path := range paths {
		if len(out) >= MaxReadingsPerSource {
			break
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		milli, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
		if err != nil {
			continue
		}
		c := float64(milli) / 1000.0
		if c < 5 || c > 125 {
			continue
		}
		val := c
		out = append(out, SensorReading{
			Metric:   MetricACPIZoneTemperature,
			Instance: fmt.Sprintf("zone-%d", i),
			Value:    &val,
		})
	}
	if len(out) == 0 {
		return nil, sensorErr(ErrSensorUnavailable, "thermal_unreadable")
	}
	return out, nil
}
