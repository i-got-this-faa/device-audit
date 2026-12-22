package telemetry

import "testing"

func TestPrivateFirmwareAndDescriptor(t *testing.T) {
	var table []byte
	for kind := byte(1); kind <= 3; kind++ {
		table = append(table, kind, 8, 0, 0, 1, 2, 0, 3)
		table = append(table, []byte("Example\x00Test Model\x00fixture-")...)
		table = append(table, '0'+kind, 0, 0)
	}
	table = append(table, smbiosType17Fixture(16, 0, 0x1a, 0, 0, "Example", "fixture-4", "tag", "part")...)
	h := firmwareIdentity(table)
	if h.Validate() != nil || len(h.Components) != 1 || h.Components[0].ID != "memory:dimm-0" || h.Components[0].PartNumber != "part" || *h.System.Serial.Value != "fixture-1" || *h.System.BoardSerial.Value != "fixture-2" || *h.System.ChassisSerial.Value != "fixture-3" || *h.Components[0].Serial.Value != "fixture-4" {
		t.Fatal("firmware field mapping")
	}
	p, err := descriptorIdentity("storage:disk-0", storageDescriptorFixture(BusTypeNVMe, false, "Example", "SSD", "rev", "fixture-5"))
	if err != nil || p.Model != "SSD" || *p.Serial.Value != "fixture-5" {
		t.Fatal("descriptor mapping")
	}
}
