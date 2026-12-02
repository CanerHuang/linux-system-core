package fwctl

import (
	"slices"
	"strings"
)

// State is what the filter on the host is, which the setting alone does not
// say: what was asked for may not all have gone in.
type State int

const (
	// StateUnknown: nothing has been applied yet, or the last apply failed
	// and the host could not be asked what its filter is, in a daemon that
	// knew nothing of it before; LastError tells the two apart.
	StateUnknown State = iota
	// StateInPlace: the chains are built and INPUT's and FORWARD's policies
	// are DROP, in every family the firewall manages. With no LastError,
	// every rule of the setting is in them; with one, the last apply was not
	// carried through, and the chains it did not get to are as they were.
	StateInPlace
	// StatePartial: as StateInPlace, but for the rules in Skipped.
	StatePartial
	// StateUnprotected: the setting has the firewall on, and some family has
	// no filter on the host: a policy is not DROP, or a chain is not jumped
	// to.
	StateUnprotected
	// StateOff: the setting has the firewall off.
	StateOff
)

// placement is whether a family's filter is in place on the host. Its zero
// value is not known: nothing has been applied, or the host could not be
// asked.
type placement int

const (
	unknownPlace placement = iota
	inPlace
	notInPlace
)

// Skipped is a rule of the setting one family does not have on the host.
type Skipped struct {
	// Kind is the table of the setting it is in: input, forward, dnat or
	// snat.
	Kind, Name string
	// Family is ipv4 or ipv6.
	Family string
	Reason string
}

// missing is a rule the host refused, and what it rendered to then, which is
// what tells a rule that stays refused from one that is refused anew.
type missing struct {
	Skipped
	lines []string
}

// is reports whether m is e, the same still.
func (m missing) is(e entry) bool {
	return m.Kind == e.kind && m.Name == e.name && slices.Equal(m.lines, e.lines)
}

// setMissing records what sec is missing in f.
func (c *Controller) setMissing(f family, sec section, rules []missing) {
	if c.skipped[f.name] == nil {
		c.skipped[f.name] = map[string][]missing{}
	}
	c.skipped[f.name][sec.name] = rules
}

// missingOf is the rules missing from a family.
func (c *Controller) missingOf(name string) []Skipped {
	var out []Skipped
	for _, sec := range []string{sectionInput, sectionForward, sectionNat} {
		for _, m := range c.skipped[name][sec] {
			out = append(out, m.Skipped)
		}
	}
	return out
}

// missingRules is the rules missing from every family.
func (c *Controller) missingRules() []Skipped {
	var out []Skipped
	for _, f := range c.families() {
		out = append(out, c.missingOf(f.name)...)
	}
	return out
}

// SkippedError is the rules a lenient apply left out, and nothing else: the
// rest of the filter is as the setting has it.
type SkippedError struct{ Rules []Skipped }

func (e *SkippedError) Error() string {
	lines := make([]string, len(e.Rules))
	for i, sk := range e.Rules {
		lines[i] = sk.String()
	}
	return strings.Join(lines, "\n")
}

// String says which rule is not installed, and why.
func (sk Skipped) String() string {
	return sk.Family + ": firewall." + sk.Kind + "." + sk.Name + " is not installed: " + sk.Reason
}

// Status is what the last apply left on the host.
type Status struct {
	State   State
	Skipped []Skipped
	// LastError is the last apply's error, or empty when it had none: the
	// rules it left out, each on a line of its own, and what else failed.
	LastError string
}

// Status reports what the last apply left on the host.
func (c *Controller) Status() Status {
	st := c.status.Load().Status
	st.Skipped = slices.Clone(st.Skipped)
	return st
}

// published is everything the other goroutines read of the controller, set at
// the end of each apply: they must not wait for mu, which an apply holds
// through every command it runs.
type published struct {
	Status
	// placed4 and placed6 are whether each family's filter is in place, and
	// manages6 whether the firewall manages IPv6 at all.
	placed4, placed6 placement
	manages6         bool
}

// MayForward4 reports whether IPv4 forwarding may be turned on while the
// setting has the firewall on: whether the IPv4 filter is in place. A rule
// left out does not count against it: what no rule accepts, FORWARD's policy
// drops.
func (c *Controller) MayForward4() bool { return c.status.Load().placed4 == inPlace }

// MayForward6 is MayForward4 for IPv6. Where the firewall does not manage
// IPv6, there is no filter to wait for.
func (c *Controller) MayForward6() bool {
	p := c.status.Load()
	return !p.manages6 || p.placed6 == inPlace
}

// ManagesIPv6 reports whether v6 rules are being pushed.
func (c *Controller) ManagesIPv6() bool { return c.status.Load().manages6 }

// Unusable names the IPv6 tool Probe found not to run, by its key and path in
// the params file, or is empty.
func (c *Controller) Unusable() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.unusable
}

// publish sets what the other goroutines see.
func (c *Controller) publish(on bool, lastErr error) {
	p := published{
		placed4:  c.placed[c.v4.name],
		manages6: c.v6 != nil,
	}
	if c.v6 != nil {
		p.placed6 = c.placed[c.v6.name]
	}
	if lastErr != nil {
		p.LastError = lastErr.Error()
	}
	p.Skipped = c.missingRules()
	lacks := func(what placement) bool { return p.placed4 == what || p.manages6 && p.placed6 == what }
	switch {
	case !on:
		p.State = StateOff
	case lacks(notInPlace):
		p.State = StateUnprotected
	case lacks(unknownPlace):
		p.State = StateUnknown
	case len(p.Skipped) > 0:
		p.State = StatePartial
	default:
		p.State = StateInPlace
	}
	c.status.Store(&p)
}
