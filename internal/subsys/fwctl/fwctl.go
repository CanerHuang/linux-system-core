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
// Rules the host refuses do not count as such a failure when there is no
// setting to fall back on: at startup, when the old setting is put back
// after a failed change, and when the filter follows a network change, the
// rules a restore refuses are left out, the rest go in and the policies are
// set all the same. A change from the API is strict instead, about what it
// brings with it: a rule refused that was not left out before the change, as
// the change has it, refuses the change as a whole, and the caller is told
// which. A rule that was left out before and is the same still — the same
// kind, name and family, rendering the same lines — stays left out, and does
// not: otherwise a box with two of them could not have one turned off. The
// failed steps other than a restore — base rules, chains, policies — have no
// rule to leave out, and leave the policies as they are either way.
//
// A rule is one [firewall.input.<name>], one forward, dnat or snat rule, in
// one family: leaving it out of IPv4 does not leave it out of IPv6. Which
// rule a restore failed on is found by putting each alone in a chain of its
// own that nothing jumps to; the chains in use change only by one restore,
// so nothing is open or closed for a moment on the way. Before that, a plain
// rule that needs no module is tried in it: when it does not go in either,
// it is the tool that does not work, no rule is to blame, and the failure is
// one of the steps that have none — the chains in use stay as they are.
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
	"path"
	"slices"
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

// tryChain is where diagnose tries rules one by one: nothing jumps to it, and
// it is deleted again.
const tryChain = "SYSTEMCORE-TRY"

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
	// the startup probe found ip6tables unusable, which unusable then names.
	v6       *family
	unusable string
	// placed is, by family, whether its filter is in place, and skipped, by
	// family and section, which rules are missing from it: a section keeps
	// its own until it is filled again, so what a failure leaves untouched
	// keeps what is known of it. mu guards both; what the others may read is
	// in status.
	placed  map[string]placement
	skipped map[string]map[string][]missing
	status  atomic.Pointer[published]

	// net maps the setting's interface names to devices.
	net config.NetworkParams
	// applied is what the last Apply that put every rule in place put there,
	// for Refresh to compare against.
	applied string
}

// New builds a controller for the firewall in p. Rules are taken in
// declaration order, which is the order they enter the chain.
func New(p *config.Params, run platform.Runner) *Controller {
	c := newController(p.Firewall, p.InputNames(), run)
	c.net = p.Network
	return c
}

func newController(fw config.FirewallParams, order []string, run platform.Runner) *Controller {
	c := &Controller{
		run:     run,
		placed:  map[string]placement{},
		skipped: map[string]map[string][]missing{},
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
	c.status.Store(&published{manages6: c.v6 != nil})
	return c
}

// Probe checks the tools before the daemon touches anything else.
//
// iptables or iptables-restore not working is fatal: the daemon would
// otherwise run believing it guards the host while nothing is enforced.
// ip6tables or ip6tables-restore not working is not — a kernel booted with
// ipv6.disable=1 has no v6 to protect — so v6 is switched off for the rest of
// this process with a warning. Failing the daemon over it would take the
// management plane down for a family that does not exist.
func (c *Controller) Probe(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, tool := range []struct{ key, path string }{{"iptables", c.v4.iptables}, {"iptables_restore", c.v4.restore}} {
		if _, err := c.run.Run(ctx, nil, tool.path, "-V"); err != nil {
			return fmt.Errorf("firewall.%s %q: probe %s: %w", tool.key, tool.path, strings.ReplaceAll(tool.key, "_", "-"), err)
		}
	}
	if c.v6 != nil {
		for _, tool := range []struct{ key, path string }{{"ip6tables", c.v6.iptables}, {"ip6tables_restore", c.v6.restore}} {
			if _, err := c.run.Run(ctx, nil, tool.path, "-V"); err != nil {
				log.Warn().Err(err).Str("tool", "firewall."+tool.key).
					Msg("fwctl: ip6tables is not usable; IPv6 will not be firewalled")
				c.v6, c.unusable = nil, fmt.Sprintf("firewall.%s %q", tool.key, tool.path)
				break
			}
		}
	}
	st := *c.status.Load()
	st.manages6 = c.v6 != nil
	c.status.Store(&st)
	return nil
}

// Apply converges the filter to s: the full ordered build when the firewall
// is enabled, a flush when it is not. It is strict: a rule the host refuses
// fails it, the other rules are not touched, and the error names the rule —
// unless the rule was left out before and s has it the same still, which is
// left out again and fails nothing. Putting the host back on the setting it
// was on (platform.Restoring) is lenient: see the package comment.
func (c *Controller) Apply(ctx context.Context, s *config.Setting) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.apply(ctx, s, platform.IsRestoring(ctx))
}

func (c *Controller) apply(ctx context.Context, s *config.Setting, lenient bool) error {
	if s.Firewall.Enabled {
		c.warnDnatOverInput(s)
	}
	var errs []error
	for _, f := range c.families() {
		var err error
		if s.Firewall.Enabled {
			err = c.build(ctx, f, s, lenient)
		} else {
			err = c.turnOff(ctx, f)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.name, err))
		}
	}
	left := c.missingRules()
	c.applied = ""
	if len(errs) == 0 && len(left) == 0 {
		c.applied = c.rendered(s)
	}
	failed := errs
	var skipped *SkippedError
	if len(left) > 0 {
		skipped = &SkippedError{Rules: left}
		failed = append(failed[:len(failed):len(failed)], skipped)
	}
	c.publish(s.Firewall.Enabled, errors.Join(failed...))
	switch {
	case lenient:
		// The whole of it, as the type says: what was left out and what
		// failed, or the one alone.
		if len(errs) == 0 {
			if skipped != nil {
				return skipped
			}
			return nil
		}
		return errors.Join(failed...)
	case len(errs) == 0 && skipped != nil:
		log.Warn().Err(skipped).Msg("fwctl: applied; these rules were left out before the change and the host still refuses them")
	}
	return errors.Join(errs...)
}

// Reconcile is the lenient Apply, after the warnings worth a line at
// startup: there is no setting to put back when a rule does not go in, so
// the ones that do go in must. There is nothing for a diff to save here: the
// chains are replaced atomically, every other step is a no-op when already in
// place, and no service is restarted. A full rebuild at startup also repairs
// drift a diff could miss, such as someone adding a rule to SYSTEMCORE by
// hand.
func (c *Controller) Reconcile(ctx context.Context, s *config.Setting) error {
	c.warnStartup(s)
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.apply(ctx, s, true)
}

// Refresh is the lenient Apply when what it renders differs from what the
// last one put in place, or the last one left something out. It is for
// changes to the rest of the setting the rules depend on — interfaces named
// by a prefix, the bridges, rules dropped with an interface — and costs
// nothing when they do not change the filter. It does not refuse the change
// it follows, so a rule the host refuses must not keep the rest from
// following.
func (c *Controller) Refresh(ctx context.Context, s *config.Setting) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.applied != "" && c.applied == c.rendered(s) {
		return nil
	}
	return c.apply(ctx, s, true)
}

// rendered is everything Apply would put in place for s, as one string.
func (c *Controller) rendered(s *config.Setting) string {
	if !s.Firewall.Enabled {
		return "off"
	}
	var b strings.Builder
	for _, f := range c.families() {
		b.WriteString(f.name + "\n" + c.inputSection(f, s).payload(nil) +
			c.forwardSection(f, s).payload(nil))
		if nat := c.natSection(f, s); len(nat.entries) > 0 {
			b.WriteString(nat.payload(nil))
		}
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
//
// The family's filter is in place once the chains are built and the policies
// set; a later step failing changes nothing about that, and neither does one
// failing before it when they were in place already. What a failure leaves is
// therefore looked up on the host.
func (c *Controller) build(ctx context.Context, f family, s *config.Setting, lenient bool) error {
	if err := c.buildFilter(ctx, f, s, lenient); err != nil {
		c.placed[f.name] = c.observe(ctx, f)
		return err
	}
	c.placed[f.name] = inPlace
	if err := c.buildNat(ctx, f, s, lenient); err != nil {
		return err
	}
	log.Info().Str("family", f.name).Int("skipped", len(c.missingOf(f.name))).Msg("fwctl: firewall applied")
	return nil
}

func (c *Controller) buildFilter(ctx context.Context, f family, s *config.Setting, lenient bool) error {
	if err := c.ensureBase(ctx, f); err != nil {
		return err
	}
	if err := c.ensureChain(ctx, f, "filter", chain, "INPUT"); err != nil {
		return err
	}
	if err := c.fill(ctx, f, c.inputSection(f, s), lenient); err != nil {
		return err
	}
	if err := c.setPolicies(ctx, f, "DROP", "DROP", "ACCEPT"); err != nil {
		return err
	}
	if err := c.ensureChain(ctx, f, "filter", forwardChain, "FORWARD"); err != nil {
		return err
	}
	return c.fill(ctx, f, c.forwardSection(f, s), lenient)
}

// buildNat rebuilds the nat chains, or removes them when no rule is enabled.
// They protect nothing, so in a lenient build their failing leaves out their
// rules, one and all, and nothing else; in a strict one, the rules that were
// left out before stay left out.
func (c *Controller) buildNat(ctx context.Context, f family, s *config.Setting, lenient bool) error {
	sec := c.natSection(f, s)
	if len(sec.entries) == 0 {
		c.natDown(ctx, f)
		c.setMissing(f, sec, nil)
		return nil
	}
	err := c.ensureChain(ctx, f, "nat", dnatChain, "PREROUTING")
	if err == nil {
		err = c.ensureChain(ctx, f, "nat", snatChain, "POSTROUTING")
	}
	if err == nil {
		if err = c.fill(ctx, f, sec, lenient); err == nil {
			return nil
		}
		if !lenient {
			return err
		}
	}
	// None of them can be there.
	refused := map[int]string{}
	for i := range sec.entries {
		refused[i] = oneLine(err.Error())
	}
	if !lenient {
		if fresh := c.newlyRefused(f, sec, refused); len(fresh) > 0 {
			return fmt.Errorf("rebuild %s: %s", sec.chainNames(), strings.Join(fresh, "; "))
		}
	}
	c.setMissing(f, sec, c.refusedRules(f, sec, refused))
	return nil
}

// fill replaces the contents of sec's chains. When the host refuses them, the
// entries it refuses alone are found. A lenient fill replaces the chains with
// the rest, and what it left out is what the section is missing. A strict one
// does the same when every entry refused was missing before, the same as it
// is now, and otherwise returns an error that names the new ones and leaves
// the chains as they were.
func (c *Controller) fill(ctx context.Context, f family, sec section, lenient bool) error {
	err := c.restore(ctx, f, sec.table, sec.payload(nil))
	if err == nil {
		c.setMissing(f, sec, nil)
		return nil
	}
	rebuild := func(err error) error { return fmt.Errorf("rebuild %s: %w", sec.chainNames(), err) }
	refused, broken := c.diagnose(ctx, f, sec, err)
	switch {
	case broken != nil:
		return rebuild(broken)
	case len(refused) == 0 && !lenient:
		return fmt.Errorf("rebuild %s%s: %w", sec.chainNames(), sctpHint(sec.payload(nil)), err)
	case !lenient:
		if fresh := c.newlyRefused(f, sec, refused); len(fresh) > 0 {
			return rebuild(errors.New(strings.Join(fresh, "; ")))
		}
	}
	skip := map[int]bool{}
	for i := range refused {
		skip[i] = true
	}
	if err := c.restore(ctx, f, sec.table, sec.payload(skip)); err != nil {
		return rebuild(err)
	}
	c.setMissing(f, sec, c.refusedRules(f, sec, refused))
	return nil
}

// newlyRefused says, a line each, which of sec's refused entries the last
// apply did not leave out of the same section as they are now: those a strict
// change is refused over.
func (c *Controller) newlyRefused(f family, sec section, refused map[int]string) []string {
	var out []string
	for i, e := range sec.entries {
		reason, ok := refused[i]
		if !ok || slices.ContainsFunc(c.skipped[f.name][sec.name], func(m missing) bool { return m.is(e) }) {
			continue
		}
		out = append(out, fmt.Sprintf("firewall.%s.%s is refused: %s", e.kind, e.name, reason))
	}
	return out
}

// refusedRules is sec's refused entries as rules that are missing.
func (c *Controller) refusedRules(f family, sec section, refused map[int]string) []missing {
	var out []missing
	for i, e := range sec.entries {
		if reason, ok := refused[i]; ok {
			out = append(out, missing{Skipped: Skipped{Kind: e.kind, Name: e.name, Family: f.name, Reason: reason}, lines: e.lines})
		}
	}
	return out
}

func (c *Controller) restore(ctx context.Context, f family, tbl, payload string) error {
	_, err := c.run.Run(ctx, []byte(payload), f.restore, "--noflush", "--table="+tbl)
	return err
}

// diagnose finds which of sec's entries the host refuses on their own, by
// putting each alone in a chain nothing jumps to; what it finds, by index,
// is why. broken is set instead when a plain rule, which needs no module, is
// refused there too: no rule of the setting is to blame then. It finds
// neither when the restore failed for another reason — it was cut off by its
// deadline, which the next would be too.
func (c *Controller) diagnose(ctx context.Context, f family, sec section, failed error) (refused map[int]string, broken error) {
	if len(sec.entries) == 0 || errors.Is(failed, context.DeadlineExceeded) || ctx.Err() != nil {
		return nil, nil
	}
	try := func(e ...entry) section { return section{table: sec.table, chains: []string{tryChain}, entries: e} }
	plain := entry{chain: tryChain, lines: []string{"-j ACCEPT"}}
	if err := c.restore(ctx, f, sec.table, try(plain).payload(nil)); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, nil
		}
		return nil, fmt.Errorf("%s installs no rule at all, not even a plain one: %s", path.Base(f.restore), reason(err))
	}
	refused = map[int]string{}
	for i, e := range sec.entries {
		payload := try(entry{chain: tryChain, lines: e.lines}).payload(nil)
		if err := c.restore(ctx, f, sec.table, payload); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				break
			}
			// What iptables says of the try is about the rule, not the chain.
			refused[i] = strings.ReplaceAll(reason(err), tryChain, e.chain) + sctpHint(payload)
		}
	}
	c.dropChain(ctx, f, sec.table, tryChain)
	return refused, nil
}

// reason is err as short as a rule's reason can be: what the command wrote to
// stderr, when it wrote anything, in one line.
func reason(err error) string {
	var cmd *platform.CmdError
	if errors.As(err, &cmd) && strings.TrimSpace(cmd.Stderr) != "" {
		return oneLine(cmd.Stderr)
	}
	return oneLine(err.Error())
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// observe reports whether f's filter is in place on the host: INPUT's and
// FORWARD's policies are DROP and jump to this package's chains. When the
// host cannot be asked, what was last known stands, which is nothing in a
// daemon that has just started.
func (c *Controller) observe(ctx context.Context, f family) placement {
	for _, w := range []struct{ from, jump string }{{"INPUT", chain}, {"FORWARD", forwardChain}} {
		out, err := c.run.Run(ctx, nil, f.iptables, "-S", w.from)
		if err != nil {
			return c.placed[f.name]
		}
		lines := strings.Split(string(out), "\n")
		if !slices.Contains(lines, "-P "+w.from+" DROP") || !slices.Contains(lines, "-A "+w.from+" -j "+w.jump) {
			return notInPlace
		}
	}
	return inPlace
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

// turnOff flushes one family, and keeps what is known of it.
func (c *Controller) turnOff(ctx context.Context, f family) error {
	if err := c.flush(ctx, f); err != nil {
		c.placed[f.name] = c.observe(ctx, f)
		return err
	}
	c.placed[f.name] = notInPlace
	delete(c.skipped, f.name)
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
