package fwctl

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"systemcore/internal/config"
	"systemcore/internal/platform"
)

// inNetns runs fn on a thread of a network namespace of its own, where
// iptables and the commands it starts see that namespace's tables.
func inNetns(t *testing.T, fn func()) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a network namespace")
	}
	if _, err := exec.LookPath(ipt); err != nil {
		t.Skip("no iptables")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // never unlocked: the thread dies with this goroutine
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			t.Errorf("unshare: %v", err)
			return
		}
		fn()
	}()
	<-done
}

func save(t *testing.T, bin string) string {
	t.Helper()
	out, err := exec.Command(bin).Output()
	if err != nil {
		t.Fatalf("%s: %v", bin, err)
	}
	return string(out)
}

// TestRealIptables applies every kind of rule with the real tools, checks
// iptables-save has them, and that turning the firewall off leaves only the
// policies, open.
func TestRealIptables(t *testing.T) {
	inNetns(t, func() {
		fw, order := firewall()
		fw.Input["app"] = config.InputSpec{Protocol: "tcp", Ports: []any{"8000-8999"}}
		fw.Input["ngap"] = config.InputSpec{Protocol: "sctp", Port: 38412}
		ssh := fw.Input["ssh"]
		ssh.Interfaces = []string{"mgmt"}
		fw.Input["ssh"] = ssh
		c := newController(fw, append(order, "app", "ngap"), platform.ExecRunner{Timeout: 10 * time.Second})
		c.net = netParams()
		ctx := context.Background()
		if err := c.Probe(ctx); err != nil {
			t.Fatal(err)
		}
		s := natSetting()
		f := fwdSetting()
		s.Network.Interface = f.Network.Interface
		s.Firewall.Forward = f.Firewall.Forward
		s.Firewall.Input = map[string]config.SettingInput{
			"ssh":  {Enabled: true, Sources: []string{"10.0.0.0/8", "fd00::/8"}},
			"icmp": {Enabled: true, Interfaces: []string{"lan"}},
			"app":  {Enabled: true, Port: 8080, PortEnd: 8089},
			"ngap": {Enabled: true, Sources: []string{"10.9.0.0/24", "fd09::/64"}},
		}
		s.Firewall.Forward["n2"] = config.SettingForward{Enabled: true, Protocol: "sctp", Port: 38412, PortEnd: 38420}
		if err := c.Apply(ctx, s); err != nil {
			t.Fatalf("apply: %v", err)
		}
		// Twice: a second apply finds everything in place.
		if err := c.Apply(ctx, s); err != nil {
			t.Fatalf("second apply: %v", err)
		}
		v4, v6 := save(t, "iptables-save"), save(t, "ip6tables-save")
		for _, want := range []string{
			"-A SYSTEMCORE -s 10.0.0.0/8 -i eth0 -p tcp -m tcp --dport 22 -j ACCEPT",
			"-A SYSTEMCORE -i eth1 -p icmp -j ACCEPT",
			"-A SYSTEMCORE -p tcp -m tcp --dport 8080:8089 -j ACCEPT",
			"-A SYSTEMCORE -s 10.9.0.0/24 -p sctp -m sctp --dport 38412 -j ACCEPT",
			"-A SYSTEMCORE-FORWARD -p sctp -m sctp --dport 38412:38420 -m comment --comment n2 -j ACCEPT",
			"-A FORWARD -j SYSTEMCORE-FORWARD",
			"-A SYSTEMCORE-FORWARD -i br0 -o br0 -j ACCEPT",
			"--dport 443:450 -m comment --comment web -j ACCEPT",
			"-A PREROUTING -j SYSTEMCORE-DNAT",
			"-A POSTROUTING -j SYSTEMCORE-SNAT",
			"-m addrtype --dst-type LOCAL -m udp --dport 27000:27015 -m comment --comment games -j DNAT --to-destination 192.168.10.30",
			"-j SNAT --to-source 203.0.113.2",
			":FORWARD DROP",
		} {
			if !strings.Contains(v4, want) {
				t.Errorf("iptables-save lacks %q", want)
			}
		}
		for _, want := range []string{"-j DNAT --to-destination [fd10::20]:443", "-p ipv6-icmp -m comment --comment ping -j ACCEPT",
			"-A SYSTEMCORE -s fd09::/64 -p sctp -m sctp --dport 38412 -j ACCEPT"} {
			if !strings.Contains(v6, want) {
				t.Errorf("ip6tables-save lacks %q", want)
			}
		}
		if strings.Count(v4, "-A PREROUTING -j SYSTEMCORE-DNAT") != 1 || strings.Count(v4, "-A FORWARD -j SYSTEMCORE-FORWARD") != 1 {
			t.Error("a jump went in twice")
		}

		// The nat rules go: their chains and jumps with them.
		s.Firewall.Dnat, s.Firewall.Snat = nil, nil
		if err := c.Apply(ctx, s); err != nil {
			t.Fatalf("apply without nat: %v", err)
		}
		if v4 = save(t, "iptables-save"); strings.Contains(v4, "SYSTEMCORE-DNAT") || strings.Contains(v4, "SYSTEMCORE-SNAT") {
			t.Errorf("nat chains left:\n%s", v4)
		}

		if err := c.Apply(ctx, setting(false, nil)); err != nil {
			t.Fatalf("off: %v", err)
		}
		v4 = save(t, "iptables-save")
		if strings.Contains(v4, "SYSTEMCORE") || strings.Contains(v4, "-A ") || strings.Contains(v4, "DROP") {
			t.Errorf("off left:\n%s", v4)
		}
	})
}
