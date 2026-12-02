package config_test

import (
	"strings"
	"testing"

	"systemcore/internal/config"
)

func TestLinkSettingRules(t *testing.T) {
	store, p := networkParams(t)
	on, off := true, false
	nic := func(autoneg *bool, speed int, duplex string) config.SettingInterface {
		return config.SettingInterface{Autoneg: autoneg, Speed: speed, Duplex: duplex}
	}
	for _, tc := range []struct {
		name string
		ifc  config.SettingInterface
		kind string
		want string // "" = accepted
	}{
		{"none", nic(nil, 0, ""), "", ""},
		{"autoneg", nic(&on, 0, ""), "", ""},
		{"autoneg one mode", nic(&on, 1000, "full"), "", ""},
		{"forced", nic(&off, 100, "half"), "", ""},
		{"forced without speed", nic(&off, 0, ""), "", "autoneg = false needs the speed and duplex"},
		{"speed alone", nic(&on, 100, ""), "", "speed and duplex go together"},
		{"duplex alone", nic(&off, 0, "full"), "", "speed and duplex go together"},
		{"no autoneg", nic(nil, 100, "full"), "", "speed and duplex need autoneg"},
		{"bad duplex", nic(&off, 100, "both"), "", `duplex "both" must be "full" or "half"`},
		{"negative speed", nic(&off, -1, "full"), "", "speed -1 must be a number of Mb/s"},
		{"vlan", nic(&on, 0, ""), config.KindVlan, "autoneg, speed and duplex are a NIC's; a vlan has none"},
		{"bridge", nic(&on, 0, ""), config.KindBridge, "autoneg, speed and duplex are a NIC's; a bridge has none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := store.Setting().Clone()
			s.Route = nil
			ifc := tc.ifc
			name := "eth3"
			switch tc.kind {
			case config.KindVlan:
				ifc.Kind, ifc.Parent, ifc.VlanID, name = config.KindVlan, "mgmt", 7, "v7"
			case config.KindBridge:
				ifc.Kind, name = config.KindBridge, "br0"
			}
			s.Network.Interface[name] = ifc
			err := s.Validate(p)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("got %v, want %q", err, tc.want)
			}
		})
	}
	// A bridge's port may have them.
	s := store.Setting().Clone()
	s.Route = nil
	s.Network.Interface["br0"] = config.SettingInterface{Kind: config.KindBridge, Ports: []string{"eth3"}}
	s.Network.Interface["eth3"] = nic(&off, 100, "full")
	if err := s.Validate(p); err != nil {
		t.Errorf("a port: %v", err)
	}
	// A clone does not share autoneg.
	c := s.Clone()
	*c.Network.Interface["eth3"].Autoneg = true
	if *s.Network.Interface["eth3"].Autoneg {
		t.Error("Clone shares autoneg")
	}
}

func TestExtraInterfacesRules(t *testing.T) {
	_, p := networkParams(t)
	for _, tc := range []struct {
		list []string
		want string
	}{
		{[]string{"ogstun*", "tun0", "*"}, ""},
		{[]string{"og*tun"}, `"*" may only end a name`},
		{[]string{"tun0", "tun0"}, `monitor.extra_interfaces[1] "tun0" is the same as [0]`},
		{[]string{"a/b"}, "monitor.extra_interfaces[0]"},
		{[]string{"averylongdevicename"}, "monitor.extra_interfaces[0]"},
	} {
		p.Monitor.ExtraInterfaces = tc.list
		err := p.Validate()
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%v refused: %v", tc.list, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%v: got %v, want %q", tc.list, err, tc.want)
		}
	}
	p.Monitor.ExtraInterfaces = []string{"ogstun*", "tun9"}
	for name, want := range map[string]bool{"ogstun": true, "ogstun12": true, "tun9": true, "tun90": false, "eth0": false} {
		if p.Monitor.Extra(name) != want {
			t.Errorf("Extra(%q) != %v", name, want)
		}
	}
}
