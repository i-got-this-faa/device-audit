package telemetry

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"golang.org/x/sys/unix"
)

const (
	ioctlNVMeAdmin = 0xC0484E41 // NVME_IOCTL_ADMIN_CMD
	ioctlSGIO      = 0x2285     // SG_IO

	driveTimeoutMS = 10_000
)

var (
	errDriveRefused = errors.New("telemetry: the drive refused the health request")
	errDriveIO      = errors.New("telemetry: drive health request failed")
)

// WriteStorageHealth reads the health of every internal drive and publishes it
// for the unprivileged daemon. It sends only read commands: the NVMe health
// log, ATA SMART READ DATA and ATA SMART RETURN STATUS.
func WriteStorageHealth() error {
	if os.Geteuid() != 0 {
		return errors.New("storage health needs root")
	}
	drives := []contracts.StorageConditionV1{}
	for _, d := range linuxDrives("/sys") {
		drives = append(drives, d.read(filepath.Join("/dev", d.Name)))
	}
	data, err := json.Marshal(drives)
	if err != nil {
		return err
	}
	return publishSnapshot(storageHealthSnapshot, data)
}

func (d linuxDrive) read(path string) contracts.StorageConditionV1 {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if err != nil {
		return d.unreadable(driveReason(err))
	}
	defer f.Close()
	s := d.condition()
	if d.Bus == "nvme" {
		log, err := nvmeHealthLog(f)
		if err != nil {
			return d.unreadable(driveReason(err))
		}
		health, err := ParseNVMeHealthLog(log)
		if err != nil {
			return d.unreadable(ReasonCollectionError)
		}
		health.apply(&s)
		return s
	}
	table, _, err := ataSMART(f, smartReadData)
	if err != nil {
		return d.unreadable(driveReason(err))
	}
	if !smartChecksumOK(table) {
		return d.unreadable(ReasonCollectionError)
	}
	failing, statusErr := false, error(nil)
	if _, sense, err := ataSMART(f, smartReturnStatus); err != nil {
		statusErr = err
	} else {
		failing, statusErr = smartFailing(sense)
	}
	applyATA(&s, failing, table)
	if statusErr != nil {
		s.FailurePredicted = nullMetric(unitFlag, driveReason(statusErr))
	}
	return s
}

func driveReason(err error) string {
	switch {
	case errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES):
		return ReasonPermissionDenied
	case errors.Is(err, errDriveRefused), errors.Is(err, unix.ENOTTY), errors.Is(err, unix.EOPNOTSUPP):
		return ReasonSensorUnavailable
	}
	return ReasonCollectionError
}

// nvmeAdminCommand is struct nvme_admin_cmd.
type nvmeAdminCommand struct {
	Opcode, Flags                            uint8
	_                                        uint16
	NSID, CDW2, CDW3                         uint32
	Metadata, Addr                           uint64
	MetadataLen, DataLen                     uint32
	CDW10, CDW11, CDW12, CDW13, CDW14, CDW15 uint32
	TimeoutMS, Result                        uint32
}

func nvmeHealthLog(f *os.File) ([]byte, error) {
	log := make([]byte, NVMeHealthLogSize)
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(&log[0])
	cmd := nvmeAdminCommand{
		Opcode: 0x02, // Get Log Page
		NSID:   0xFFFFFFFF,
		Addr:   uint64(uintptr(unsafe.Pointer(&log[0]))), DataLen: NVMeHealthLogSize,
		CDW10:     nvmeLogPageHealthInfo | (NVMeHealthLogSize/4-1)<<16,
		TimeoutMS: driveTimeoutMS,
	}
	status, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), ioctlNVMeAdmin, uintptr(unsafe.Pointer(&cmd)))
	if errno != 0 {
		return nil, errno
	}
	if status != 0 {
		return nil, errDriveRefused
	}
	return log, nil
}

// sgIOHeader is struct sg_io_hdr.
type sgIOHeader struct {
	InterfaceID, Direction          int32
	CmdLen, MaxSenseLen             uint8
	IovecCount                      uint16
	DataLen                         uint32
	Data, Cmd, Sense                uintptr
	TimeoutMS, Flags                uint32
	PackID                          int32
	UserPtr                         uintptr
	Status, MaskedStatus, MsgStatus uint8
	SenseLen                        uint8
	HostStatus, DriverStatus        uint16
	Residual                        int32
	DurationMS, Info                uint32
}

const (
	smartReadData     = 0xD0
	smartReturnStatus = 0xDA
)

// smartCDB builds ATA PASS-THROUGH (16) for one SMART subcommand.
func smartCDB(feature byte) []byte {
	cdb := make([]byte, 16)
	cdb[0] = 0x85
	if feature == smartReadData {
		cdb[1], cdb[2] = 4<<1, 0x0E // PIO in, one 512-byte block
	} else {
		cdb[1], cdb[2] = 3<<1, 0x20 // no data, return the ATA registers
	}
	cdb[4], cdb[6] = feature, 1
	cdb[10], cdb[12] = 0x4F, 0xC2 // SMART signature
	cdb[14] = 0xB0                // SMART
	return cdb
}

func ataSMART(f *os.File, feature byte) (data, sense []byte, err error) {
	cdb, sense, data := smartCDB(feature), make([]byte, 32), make([]byte, 512)
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(&cdb[0])
	pin.Pin(&sense[0])
	pin.Pin(&data[0])
	hdr := sgIOHeader{InterfaceID: 'S', Direction: -1, CmdLen: uint8(len(cdb)), MaxSenseLen: uint8(len(sense)),
		Cmd: uintptr(unsafe.Pointer(&cdb[0])), Sense: uintptr(unsafe.Pointer(&sense[0])), TimeoutMS: driveTimeoutMS}
	if feature == smartReadData {
		hdr.Direction, hdr.DataLen, hdr.Data = -3, uint32(len(data)), uintptr(unsafe.Pointer(&data[0]))
	}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), ioctlSGIO, uintptr(unsafe.Pointer(&hdr))); errno != 0 {
		return nil, nil, errno
	}
	if hdr.HostStatus != 0 {
		return nil, nil, errDriveIO
	}
	if feature == smartReadData && hdr.Status != 0 {
		return nil, nil, errDriveRefused
	}
	return data, sense, nil
}

// smartChecksumOK checks the SMART data structure: its 512 bytes sum to zero.
// An all-zero table also does, so it is refused.
func smartChecksumOK(table []byte) bool {
	var sum byte
	for _, b := range table {
		sum += b
	}
	return sum == 0 && !bytes.Equal(table, make([]byte, len(table)))
}

// smartFailing reads the ATA registers that SMART RETURN STATUS leaves in the
// sense data, in descriptor or fixed format. The drive inverts the SMART
// signature when it predicts its own failure.
func smartFailing(sense []byte) (bool, error) {
	var mid, high byte
	switch {
	case len(sense) >= 22 && sense[0]&0x7F == 0x72 && sense[8] == 0x09:
		mid, high = sense[17], sense[19]
	case len(sense) >= 12 && sense[0]&0x7F == 0x70:
		mid, high = sense[10], sense[11]
	}
	switch {
	case mid == 0x4F && high == 0xC2:
		return false, nil
	case mid == 0xF4 && high == 0x2C:
		return true, nil
	}
	return false, errDriveRefused
}
