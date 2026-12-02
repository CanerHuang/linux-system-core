package config

import (
	"crypto/rand"
	"fmt"
	"net"
	"regexp"
)

// macRE is how a mac is written in the setting: six pairs of hex digits
// separated by colons, either case. net.ParseMAC takes more than that —
// dashes, dots, 8- and 20-byte addresses — none of which a bridge has.
var macRE = regexp.MustCompile(`^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$`)

// ParseMAC reads a bridge's mac as the setting writes it. It checks the
// writing only; checkMAC has the rest of the rules.
func ParseMAC(s string) (net.HardwareAddr, error) {
	if !macRE.MatchString(s) {
		return nil, fmt.Errorf("%q is not a mac: six pairs of hex digits separated by colons, as in 02:1a:2b:3c:4d:5e", s)
	}
	return net.ParseMAC(s)
}

// checkMAC applies the rules every mac in the setting has: the writing, a
// unicast address, not all zeros. It does not have to be a locally
// administered one, so a NIC's own address can be given.
func checkMAC(where, s string) error {
	mac, err := ParseMAC(s)
	if err != nil {
		return fmt.Errorf("%s: %w", where, err)
	}
	if mac[0]&1 != 0 {
		return fmt.Errorf("%s %q is a multicast address (the lowest bit of the first byte is 1); a bridge's mac has to be unicast", where, s)
	}
	if string(mac) == string(make([]byte, 6)) {
		return fmt.Errorf("%s %q is all zeros", where, s)
	}
	return nil
}

// randomMAC is a random unicast, locally administered address: six random
// bytes, the lowest bit of the first cleared and the next one set.
func randomMAC() string {
	b := make([]byte, 6)
	rand.Read(b)
	b[0] = b[0]&^0x01 | 0x02
	return net.HardwareAddr(b).String()
}

// macKey is a mac of the setting as compared, whatever its case; "" for one
// that does not parse.
func macKey(s string) string {
	mac, err := ParseMAC(s)
	if err != nil {
		return ""
	}
	return string(mac)
}

// bridges returns the names of the bridges of s, sorted.
func (s *Setting) bridges() []string {
	var out []string
	for _, name := range sortedKeys(s.Network.Interface) {
		if s.Network.Interface[name].Kind == KindBridge {
			out = append(out, name)
		}
	}
	return out
}

// MissingMACs names the bridges of s without a mac, sorted.
func (s *Setting) MissingMACs() []string {
	var out []string
	for _, name := range s.bridges() {
		if s.Network.Interface[name].MAC == "" {
			out = append(out, name)
		}
	}
	return out
}

// fillMACs gives every bridge of s without a mac a random one that no other
// bridge of s has, and returns their names, sorted.
func (s *Setting) fillMACs() []string {
	missing := s.MissingMACs()
	if len(missing) == 0 {
		return nil
	}
	taken := map[string]bool{}
	for _, name := range s.bridges() {
		if k := macKey(s.Network.Interface[name].MAC); k != "" {
			taken[k] = true
		}
	}
	for _, name := range missing {
		mac := randomMAC()
		for taken[macKey(mac)] {
			mac = randomMAC()
		}
		taken[macKey(mac)] = true
		ifc := s.Network.Interface[name]
		ifc.MAC = mac
		s.Network.Interface[name] = ifc
	}
	return missing
}

// takeMACs sets the mac of every bridge of s to that of the bridge of the
// same name in from, and to none when from has no such bridge: what a bridge
// is called on this box keeps its address, whatever the new setting says.
func (s *Setting) takeMACs(from *Setting) {
	for _, name := range s.bridges() {
		ifc := s.Network.Interface[name]
		ifc.MAC = ""
		if was, ok := from.Network.Interface[name]; ok && was.Kind == KindBridge {
			ifc.MAC = was.MAC
		}
		s.Network.Interface[name] = ifc
	}
}

// clearMACs leaves every bridge of s without a mac.
func (s *Setting) clearMACs() {
	for _, name := range s.bridges() {
		ifc := s.Network.Interface[name]
		ifc.MAC = ""
		s.Network.Interface[name] = ifc
	}
}

// checkGivenMACs checks the mac each bridge of s carries on its own, as for
// a setting whose macs are not taken: the writing and the address, but not
// whether two bridges share one.
func (s *Setting) checkGivenMACs() error {
	var ps problems
	for _, name := range s.bridges() {
		if mac := s.Network.Interface[name].MAC; mac != "" {
			ps.add(checkMAC("network.interface."+name+".mac", mac))
		}
	}
	return ps.err()
}
