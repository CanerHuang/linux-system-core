// Package fwctl owns the host's packet filter: the INPUT and FORWARD
// policies, a handful of always-on base rules, the SYSTEMCORE chain that
// carries the [firewall.input.*] rules, SYSTEMCORE-FORWARD for the forward
// rules, and in the nat table SYSTEMCORE-DNAT and SYSTEMCORE-SNAT.
//
// Every change is ordered so that the host is never locked out halfway:
//
//  1. Base rules on INPUT — loopback, established/related, and for IPv6 the
//     neighbour discovery messages without which v6 stops working at all.
//  2. The SYSTEMCORE chain and the INPUT jump into it.
//  3. iptables-restore --noflush rebuilds the chain atomically.
//  4. Only then the policies: INPUT DROP, FORWARD DROP, OUTPUT ACCEPT.
//  5. SYSTEMCORE-FORWARD and the FORWARD jump into it, then the nat chains,
//     each rebuilt the same way. The host is protected from step 4 on, so a
//     failure here leaves forwarding closed rather than INPUT open.
//
// A failure at any step before 4 returns without touching the policy, so the
// worst outcome of a failed apply is "still open", never "locked out with a
// half-built chain" (INV-06). Turning the firewall off runs the other way
// round: open the policies first, then tear down (INV-07).
//
// The nat table is touched only while a dnat or snat rule is enabled: a box
// without one never gets the table, and one that had them gets its chains
// and jumps removed.
//
// IPv4 and IPv6 are two independent families going through the same steps
// with their own tools. A family failing does not stop the other one from
// converging: each one's state is consistent on its own.
package fwctl

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/rs/zerolog/log"

	"systemcore/internal/config"
	"systemcore/internal/platform"
)

// chain is the filter-table chain this package owns outright. Nothing else
// writes to it, which is what lets a restore replace its contents wholesale.
const chain = "SYSTEMCORE"

// maxDuplicates bounds the loops that delete a rule until it is gone. A rule
// is only ever inserted after -C says it is absent, so one copy is the norm;
// the bound only keeps a misbehaving iptables from spinning the loop forever.
const maxDuplicates = 16

// family is one address family's tools and the bits of syntax that differ
// between iptables and ip6tables.
type family struct {
	name     string
	iptables string
	restore  string
	// icmp is the -p value for the icmp protocol: "icmp" for v4 and
	// "ipv6-icmp" for v6. One [firewall.input.*] rule with protocol icmp
	// covers both families.
	icmp string
	// owns reports whether a source prefix belongs to this family.
	owns func(netip.Prefix) bool
	// base are the INPUT rules that are always present while the firewall is
	// on, in the order they should appear at the head of the chain.
	base [][]string
}

// commonBase keeps the daemon reachable through every later step: loopback
// for local clients, and established/related so that tightening a rule's
// sources does not cut the session of the operator who just did it.
var commonBase = [][]string{
	{"-i", "lo", "-j", "ACCEPT"},
	{"-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
}

// ndpTypes are the ICMPv6 neighbour discovery messages (router solicitation
// and advertisement, neighbour solicitation and advertisement, redirect). v6
// address resolution runs on them, so a DROP policy without these rules does
// not close ports — it takes IPv6 down entirely. They are part of the base,
// not of [firewall.input.icmp], which is about echo requests and the like.
var ndpTypes = []int{133, 134, 135, 136, 137}

func v6Base() [][]string {
	base := append([][]string(nil), commonBase...)
	for _, t := range ndpTypes {
		base = append(base, []string{"-p", "ipv6-icmp", "--icmpv6-type", strconv.Itoa(t), "-j", "ACCEPT"})
	}
	return base
}

// rule is one [firewall.input.<name>] declaration, kept in chain order.
type rule struct {
	name string
	spec config.InputSpec
}

// Controller converges the packet filter to a Setting.
type Controller struct {
	run   platform.Runner
	rules []rule

	// mu serializes host-side changes. The config store already serializes
	// mutations, but startup reconcile and a later Apply must not interleave
	// iptables calls either, and the lock costs nothing.
	mu sync.Mutex
	v4 family
	// v6 is nil when IPv6 is not managed: the ip6tables paths are empty, or
	// the startup probe found ip6tables unusable.
	v6 *family
	// lastFailed is whether the last Apply or Reconcile failed.
	lastFailed atomic.Bool

	// net maps the setting's interface names to devices.
	net config.NetworkParams
	// applied is what the last Apply that succeeded put in place, for
	// Refresh to compare against.
	applied string
}

// LastFailed reports whether the last Apply or Reconcile failed: the filter
// may then be anywhere between the old rules and the new, FORWARD's policy
// included.
func (c *Controller) LastFailed() bool { return c.lastFailed.Load() }

// New builds a controller for the firewall in p. Rules are taken in
// declaration order, which is the order they enter the chain.
func New(p *config.Params, run platform.Runner) *Controller {
	c := newController(p.Firewall, p.InputNames(), run)
	c.net = p.Network
	return c
}

func newController(fw config.FirewallParams, order []string, run platform.Runner) *Controller {
	c := &Controller{
		run: run,
		v4: family{
			name:     "ipv4",
			iptables: fw.IPTables,
			restore:  fw.IPTablesRestore,
			icmp:     "icmp",
			owns:     func(p netip.Prefix) bool { return p.Addr().Is4() },
			base:     commonBase,
		},
	}
	if fw.IPv6Managed() {
		c.v6 = &family{
			name:     "ipv6",
			iptables: fw.IP6Tables,
			restore:  fw.IP6TablesRestore,
			icmp:     "ipv6-icmp",
			owns:     func(p netip.Prefix) bool { return !p.Addr().Is4() },
			base:     v6Base(),
		}
	}
	for _, name := range order {
		c.rules = append(c.rules, rule{name: name, spec: fw.Input[name]})
	}
	return c
}

// Probe checks the tools before the daemon touches anything else.
//
// iptables not working is fatal: the daemon would otherwise run believing it
// guards the host while nothing is enforced. ip6tables not working is not —
// a kernel booted with ipv6.disable=1 has no v6 to protect — so v6 is
// switched off for the rest of this process with a warning. Failing the
// daemon over it would take the management plane down for a family that
// does not exist.
func (c *Controller) Probe(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, err := c.run.Run(ctx, nil, c.v4.iptables, "-V"); err != nil {
		return fmt.Errorf("probe iptables: %w", err)
	}
	if c.v6 != nil {
		if _, err := c.run.Run(ctx, nil, c.v6.iptables, "-V"); err != nil {
			log.Warn().Err(err).Msg("fwctl: ip6tables is not usable; IPv6 will not be firewalled")
			c.v6 = nil
		}
	}
	return nil
}

// ManagesIPv6 reports whether v6 rules are being pushed.
func (c *Controller) ManagesIPv6() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.v6 != nil
}

// Apply converges the filter to s: the full ordered build when the firewall
// is enabled, a flush when it is not.
func (c *Controller) Apply(ctx context.Context, s *config.Setting) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.apply(ctx, s)
}

func (c *Controller) apply(ctx context.Context, s *config.Setting) error {
	if s.Firewall.Enabled {
		c.warnDnatOverInput(s)
	}
	var errs []error
	for _, f := range c.families() {
		var err error
		if s.Firewall.Enabled {
			err = c.build(ctx, f, s)
		} else {
			err = c.flush(ctx, f)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.name, err))
		}
	}
	c.lastFailed.Store(len(errs) > 0)
	c.applied = ""
	if len(errs) == 0 {
		c.applied = c.rendered(s)
	}
	return errors.Join(errs...)
}

// Reconcile is Apply, after the warnings worth a line at startup. There is
// nothing for a diff to save here: the chains are replaced atomically, every
// other step is a no-op when already in place, and no service is restarted.
// A full rebuild at startup also repairs drift a diff could miss, such as
// someone adding a rule to SYSTEMCORE by hand.
func (c *Controller) Reconcile(ctx context.Context, s *config.Setting) error {
	c.warnStartup(s)
	return c.Apply(ctx, s)
}

// Refresh applies s when what it renders differs from what the last Apply
// put in place, or that Apply failed. It is for changes to the rest of the
// setting the rules depend on — interfaces named by a prefix, the bridges,
// rules dropped with an interface — and costs nothing when they do not
// change the filter.
func (c *Controller) Refresh(ctx context.Context, s *config.Setting) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.applied != "" && c.applied == c.rendered(s) {
		return nil
	}
	return c.apply(ctx, s)
}

// rendered is everything Apply would put in place for s, as one string.
func (c *Controller) rendered(s *config.Setting) string {
	if !s.Firewall.Enabled {
		return "off"
	}
	var b strings.Builder
	for _, f := range c.families() {
		nat, _ := c.natPayload(f, s)
		b.WriteString(f.name + "\n" + c.inputPayload(f, s) + c.forwardPayload(f, s) + nat)
	}
	return b.String()
}

func (c *Controller) families() []family {
	if c.v6 == nil {
		return []family{c.v4}
	}
	return []family{c.v4, *c.v6}
}

// build runs the steps for one family. Each step returns on failure, so the
// policy step is reached only when the chain it locks behind is complete.
func (c *Controller) build(ctx context.Context, f family, s *config.Setting) error {
	if err := c.ensureBase(ctx, f); err != nil {
		return err
	}
	if err := c.ensureChain(ctx, f, "filter", chain, "INPUT"); err != nil {
		return err
	}
	payload := c.inputPayload(f, s)
	if _, err := c.run.Run(ctx, []byte(payload), f.restore, "--noflush", "--table=filter"); err != nil {
		return fmt.Errorf("rebuild %s chain%s: %w", chain, sctpHint(payload), err)
	}
	if err := c.setPolicies(ctx, f, "DROP", "DROP", "ACCEPT"); err != nil {
		return err
	}
	if err := c.ensureChain(ctx, f, "filter", forwardChain, "FORWARD"); err != nil {
		return err
	}
	forward := c.forwardPayload(f, s)
	if _, err := c.run.Run(ctx, []byte(forward), f.restore, "--noflush", "--table=filter"); err != nil {
		return fmt.Errorf("rebuild %s chain%s: %w", forwardChain, sctpHint(forward), err)
	}
	nat, any := c.natPayload(f, s)
	if !any {
		c.natDown(ctx, f)
	} else {
		if err := c.ensureChain(ctx, f, "nat", dnatChain, "PREROUTING"); err != nil {
			return err
		}
		if err := c.ensureChain(ctx, f, "nat", snatChain, "POSTROUTING"); err != nil {
			return err
		}
		if _, err := c.run.Run(ctx, []byte(nat), f.restore, "--noflush", "--table=nat"); err != nil {
			return fmt.Errorf("rebuild %s and %s chains: %w", dnatChain, snatChain, err)
		}
	}
	log.Info().Str("family", f.name).Int("payload_bytes", len(payload)+len(forward)).Bool("nat", any).
		Msg("fwctl: firewall applied")
	return nil
}

// sctpHint names what a restore with sctp rules needs, for its error: the
// kernel module xt_sctp, which iptables loads itself, and whose absence is
// what makes such a restore fail on a box that has everything else.
func sctpHint(payload string) string {
	if strings.Contains(payload, " -p sctp ") {
		return " (the setting has sctp rules, which need the kernel module xt_sctp)"
	}
	return ""
}

// table is the -t arguments for a table: none for filter, iptables' default.
func table(name string) []string {
	if name == "filter" {
		return nil
	}
	return []string{"-t", name}
}

// natDown removes the nat chains and their jumps where an earlier apply made
// them. Asking for a chain does not create the table, so a box that never had
// a nat rule never gets one. Like the rest of a teardown it is best-effort.
func (c *Controller) natDown(ctx context.Context, f family) {
	for _, ch := range []struct{ name, from string }{{dnatChain, "PREROUTING"}, {snatChain, "POSTROUTING"}} {
		if _, err := c.run.Run(ctx, nil, f.iptables, append(table("nat"), "-S", ch.name)...); err != nil {
			continue
		}
		c.removeAll(ctx, f, "nat", ch.from, []string{"-j", ch.name})
		c.dropChain(ctx, f, "nat", ch.name)
	}
}

// dropChain empties and deletes one of this package's chains.
func (c *Controller) dropChain(ctx context.Context, f family, tbl, name string) {
	if _, err := c.run.Run(ctx, nil, f.iptables, append(table(tbl), "-F", name)...); err != nil {
		log.Debug().Err(err).Str("family", f.name).Msg("fwctl: flush " + name + " skipped")
	} else if _, err := c.run.Run(ctx, nil, f.iptables, append(table(tbl), "-X", name)...); err != nil {
		log.Warn().Err(err).Str("family", f.name).Msg("fwctl: delete chain " + name + " failed")
	}
}

// ensureBase puts any missing base rule at the head of INPUT. The head rather
// than the tail, so that rules another tool appended to INPUT cannot sit in
// front of them: established connections must survive whatever comes later
// in the chain, including our own jump. Inserting in reverse leaves a fresh
// chain in the documented order.
func (c *Controller) ensureBase(ctx context.Context, f family) error {
	for i := len(f.base) - 1; i >= 0; i-- {
		args := f.base[i]
		if c.present(ctx, f, "filter", "INPUT", args) {
			continue
		}
		if _, err := c.run.Run(ctx, nil, f.iptables, append([]string{"-I", "INPUT", "1"}, args...)...); err != nil {
			return fmt.Errorf("install base INPUT rule %q: %w", strings.Join(args, " "), err)
		}
		log.Info().Str("family", f.name).Strs("rule", args).Msg("fwctl: added base INPUT rule")
	}
	return nil
}

// ensureChain creates one of this package's chains when missing and makes
// the built-in chain from jump to it. The jump is appended: anything another
// tool accepted there stays accepted, and its own chains — docker's among
// them — come first.
func (c *Controller) ensureChain(ctx context.Context, f family, tbl, name, from string) error {
	t := table(tbl)
	// -S exits non-zero for a chain that does not exist. Checking first
	// avoids telling "already exists" from a real -N failure by its message.
	if _, err := c.run.Run(ctx, nil, f.iptables, append(t, "-S", name)...); err != nil {
		if _, err := c.run.Run(ctx, nil, f.iptables, append(t, "-N", name)...); err != nil {
			return fmt.Errorf("create chain %s: %w", name, err)
		}
	}
	jump := []string{"-j", name}
	if !c.present(ctx, f, tbl, from, jump) {
		if _, err := c.run.Run(ctx, nil, f.iptables, append(append(t, "-A", from), jump...)...); err != nil {
			return fmt.Errorf("install %s jump to %s: %w", from, name, err)
		}
		log.Info().Str("family", f.name).Msgf("fwctl: installed %s jump to %s", from, name)
	}
	return nil
}

// present reports whether a built-in chain already carries the rule. Any
// failure of -C counts as absent; if the reason was something other than
// absence, the insert that follows fails too and reports it.
func (c *Controller) present(ctx context.Context, f family, tbl, from string, args []string) bool {
	_, err := c.run.Run(ctx, nil, f.iptables, append(append(table(tbl), "-C", from), args...)...)
	return err == nil
}

// setPolicies sets INPUT, FORWARD and OUTPUT, always all three, so a partly
// converged earlier attempt is finished off.
func (c *Controller) setPolicies(ctx context.Context, f family, in, fwd, out string) error {
	for _, p := range [...]struct{ chain, policy string }{
		{"INPUT", in}, {"FORWARD", fwd}, {"OUTPUT", out},
	} {
		if _, err := c.run.Run(ctx, nil, f.iptables, "-P", p.chain, p.policy); err != nil {
			return fmt.Errorf("set %s policy %s: %w", p.chain, p.policy, err)
		}
	}
	return nil
}

// flush turns one family's firewall off. The policies are opened first and a
// failure there stops everything: removing rules behind a DROP policy is how
// a host gets locked out. Once open, every step is best-effort — whatever is
// left behind is harmless under ACCEPT.
//
// Only what this package installed is removed: the jumps, its chains — the
// nat ones too, stopping address translation — and the base rules. The
// built-in chains are not flushed wholesale, because they may carry rules
// other software on the host depends on (container runtimes, VPNs), and
// those are not ours to drop.
func (c *Controller) flush(ctx context.Context, f family) error {
	if err := c.setPolicies(ctx, f, "ACCEPT", "ACCEPT", "ACCEPT"); err != nil {
		return fmt.Errorf("open policies: %w", err)
	}
	c.removeAll(ctx, f, "filter", "INPUT", []string{"-j", chain})
	c.dropChain(ctx, f, "filter", chain)
	c.removeAll(ctx, f, "filter", "FORWARD", []string{"-j", forwardChain})
	c.dropChain(ctx, f, "filter", forwardChain)
	c.natDown(ctx, f)
	for _, args := range f.base {
		c.removeAll(ctx, f, "filter", "INPUT", args)
	}
	log.Info().Str("family", f.name).Msg("fwctl: firewall flushed (policies open)")
	return nil
}

// removeAll deletes every copy of one rule from a built-in chain.
func (c *Controller) removeAll(ctx context.Context, f family, tbl, from string, args []string) {
	for range maxDuplicates {
		if !c.present(ctx, f, tbl, from, args) {
			return
		}
		if _, err := c.run.Run(ctx, nil, f.iptables, append(append(table(tbl), "-D", from), args...)...); err != nil {
			log.Warn().Err(err).Str("family", f.name).Strs("rule", args).Msgf("fwctl: remove %s rule failed", from)
			return
		}
	}
}
