package syslog

import (
	"testing"
	"time"
)

func TestVendors(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.Local)
	type want struct {
		host, vendor, module, mnemonic, level, iface, state string
		fields                                              map[string]string
	}
	cases := []struct {
		name, line string
		w          want
	}{
		{"ruijie", "<189>Dec  4 10:00:00 RG-S6000 %LINEPROTO-5-UPDOWN: Line protocol on Interface TenGigabitEthernet 0/1, changed state to down",
			want{"RG-S6000", "cisco", "LINEPROTO", "UPDOWN", "notice", "TenGigabitEthernet0/1", "down", nil}},
		{"Arista", "<187>Dec  4 10:00:00 leaf1 Ebra: %LINEPROTO-5-UPDOWN: Line protocol on Interface Ethernet12, changed state to up",
			want{"leaf1", "cisco", "LINEPROTO", "UPDOWN", "notice", "Ethernet12", "up", nil}},
		{"zte", "<189>Dec  4 10:00:00 ZXR10 An alarm 33280 ID 1 level 3 occurred at 10:00:00 12-04-2026 sent by ZXR10 MCP-1 %IFM% Physical interface gei-0/1/0/1 is down",
			want{"ZXR10", "zte", "IFM", "", "error", "gei-0/1/0/1", "down", nil}},
		{"Juniper 3164", "<28>Dec  4 10:00:00 mx960 mib2d[1803]: SNMP_TRAP_LINK_DOWN: ifIndex 532, ifAdminStatus up(1), ifOperStatus down(2), ifName ge-0/0/1",
			want{"mx960", "juniper", "mib2d", "SNMP_TRAP_LINK_DOWN", "warning", "ge-0/0/1", "down", nil}},
		{"Juniper 5424", "<28>1 2026-12-04T10:00:00.123+08:00 mx960 mib2d 1803 SNMP_TRAP_LINK_DOWN [junos@2636.1.1.1.2.21 snmp-interface-index=\"532\" interface-name=\"ge-0/0/1\"] ifIndex 532, ifOperStatus down(2), ifName ge-0/0/1",
			want{"mx960", "", "mib2d", "SNMP_TRAP_LINK_DOWN", "warning", "ge-0/0/1", "down", nil}},
		{"fortinet", `<185>date=2026-12-04 time=10:00:00 devname="FG100F" devid="FG100FTK000" logid="0100020005" type="event" subtype="system" level="critical" msg="Interface port3 link status is down"`,
			want{"FG100F", "fortinet", "system", "0100020005", "crit", "port3", "down", map[string]string{"type": "event", "devid": "FG100FTK000"}}},
		{"hillstone", "<190>Dec  4 10:00:00 SG-6000 Event@NET: Interface ethernet0/1 link down",
			want{"SG-6000", "hillstone", "Event", "NET", "info", "ethernet0/1", "down", nil}},
		{"no PRI, ISO time", "2026-12-04T10:00:00+0800 srv1 sshd[99]: error: Failed password for root from 1.2.3.4",
			want{"srv1", "", "sshd", "", "error", "", "", nil}},
		{"JSON", `<14>Dec  4 10:00:00 app1 {"level":"warning","message":"disk almost full","disk":{"used_pct":93}}`,
			want{"app1", "json", "", "", "warning", "", "", map[string]string{"disk.used_pct": "93"}}},
		{"huawei GE port", "<188>Dec  4 2026 10:00:00 HW-S5700 %%01IFNET/4/LINK_STATE(l)[12]:The line protocol IP on the interface GigabitEthernet0/0/1 has entered the DOWN state.",
			want{"HW-S5700", "huawei", "IFNET", "LINK_STATE", "warning", "GigabitEthernet0/0/1", "down", nil}},
	}
	for _, c := range cases {
		m := Parse(c.line, "10.0.0.9", now)
		w := c.w
		if m.Host != w.host || m.Vendor != w.vendor || m.Module != w.module || m.Mnemonic != w.mnemonic || m.Level != w.level ||
			m.Fields["interface"] != w.iface || m.Fields["state"] != w.state || !m.Known {
			t.Errorf("%s\n got  host=%q vendor=%q module=%q mn=%q level=%q iface=%q state=%q known=%v\n want %+v\n msg=%q",
				c.name, m.Host, m.Vendor, m.Module, m.Mnemonic, m.Level, m.Fields["interface"], m.Fields["state"], m.Known, w, m.Message)
		}
		for k, v := range w.fields {
			if m.Fields[k] != v {
				t.Errorf("%s: field %s=%q, want %q (all fields %v)", c.name, k, m.Fields[k], v, m.Fields)
			}
		}
	}
	if m := Parse("random text without header", "1.1.1.1", now); m.Known {
		t.Error("plain text must not be marked recognized")
	}
}

// Lenovo XCC codes are FQXS + 3 letters + 4 digits + 1 letter; lookalikes
// must not be claimed as BMC. Fortinet logs without devname and the HP
// vsfd/sapd/wms daemons are recognised too.
func TestVendorRecognitionAdditions(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.Local)
	positives := []struct{ name, line, vendor, module, mnemonic string }{
		{"lenovo xcc", "<188>Dec  4 10:00:00 srv1-xcc FQXSPPW0006I : Power supply 1 has lost input.", "bmc", "xcc", "FQXSPPW0006I"},
		{"lenovo xcc fan", "<186>Dec  4 10:00:00 srv1-xcc FQXSFAN0001M : Fan 2 failed.", "bmc", "xcc", "FQXSFAN0001M"},
		{"fortinet no devname", `<186>Dec  4 10:00:00 fgt1 date=2026-12-04 time=10:00:00 logid="0100022011" type="event" subtype="system" level="critical" msg="Kernel enters memory conserve mode"`, "fortinet", "", ""},
		{"hp vsfd", "<186>Dec  4 10:00:00 aruba1 vsfd[1350]: VSF link 1 is down", "hp", "vsfd", ""},
		{"hp sapd", "<188>Dec  4 10:00:00 aruba1 sapd[2200]: <302006> AP AP-Floor3-05 is down", "hp", "sapd", ""},
		{"hp wms rogue code", "<188>Dec  4 10:00:00 aruba1 wms[2200]: <124001> Rogue AP detected", "hp", "wms", ""},
	}
	for _, c := range positives {
		m := Parse(c.line, "10.0.0.9", now)
		if m.Vendor != c.vendor || (c.module != "" && m.Module != c.module) || (c.mnemonic != "" && m.Mnemonic != c.mnemonic) || !m.Known {
			t.Errorf("%s: got vendor=%q module=%q mnemonic=%q known=%v, want %q/%q/%q",
				c.name, m.Vendor, m.Module, m.Mnemonic, m.Known, c.vendor, c.module, c.mnemonic)
		}
	}
	for _, line := range []string{
		"<188>Dec  4 10:00:00 srv1 FQXS123456 : not a Lenovo code",
		"<188>Dec  4 10:00:00 srv1 FQXSABC12345 : five digits, not a Lenovo code",
		"<188>Dec  4 10:00:00 srv1 FQXSABCD0001I : four letters, not a Lenovo code",
		"<188>Dec  4 10:00:00 srv1 FQXSPPW00061 : digit suffix, not a Lenovo code",
	} {
		if m := Parse(line, "10.0.0.9", now); m.Vendor == "bmc" {
			t.Errorf("lookalike claimed as bmc: %q -> module=%q mnemonic=%q", line, m.Module, m.Mnemonic)
		}
	}
}
