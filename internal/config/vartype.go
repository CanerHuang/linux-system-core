package config

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// VarSpec declares the type of one service var. The values themselves live in
// the setting file; the rules live here, in the read-only params, so that a
// ConfigImport cannot loosen or delete the rule it is about to be checked
// against.
type VarSpec struct {
	Type     string   `toml:"type"`
	Required bool     `toml:"required"`
	Min      *float64 `toml:"min"`
	Max      *float64 `toml:"max"`
	Values   []string `toml:"values"`
	Pattern  string   `toml:"pattern"`
}

// Var types. `host` is the named union of domain and ip — the only union that
// comes up in practice, which is why there is no comma syntax for combining
// types (that would also invite meaningless combinations like "int,domain").
const (
	TypeString   = "string"
	TypeToken    = "token"
	TypeInt      = "int"
	TypeBool     = "bool"
	TypePort     = "port"
	TypeIP       = "ip"
	TypeIPv4     = "ipv4"
	TypeIPv6     = "ipv6"
	TypeCIDR     = "cidr"
	TypeDomain   = "domain"
	TypeHost     = "host"
	TypePath     = "path"
	TypeDuration = "duration"
	TypeEnum     = "enum"
)

var knownTypes = map[string]bool{
	TypeString: true, TypeToken: true, TypeInt: true, TypeBool: true,
	TypePort: true, TypeIP: true, TypeIPv4: true, TypeIPv6: true,
	TypeCIDR: true, TypeDomain: true, TypeHost: true, TypePath: true,
	TypeDuration: true, TypeEnum: true,
}

// token: alphanumerics plus - and _, first and last char alphanumeric.
var tokenRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?$`)

// validateSpec checks the declaration itself, at params load time. A typo in a
// type name should fail the daemon at startup, not silently accept every value.
func (v VarSpec) validateSpec(where string) error {
	if v.Type == "" {
		return fmt.Errorf("%s: type is required", where)
	}
	if !knownTypes[v.Type] {
		return fmt.Errorf("%s: unknown type %q", where, v.Type)
	}
	if v.Type == TypeEnum && len(v.Values) == 0 {
		return fmt.Errorf("%s: type=enum requires a non-empty values list", where)
	}
	if v.Type != TypeEnum && len(v.Values) > 0 {
		return fmt.Errorf("%s: values is only meaningful with type=enum", where)
	}
	if v.Min != nil && v.Max != nil && *v.Min > *v.Max {
		return fmt.Errorf("%s: min %v is greater than max %v", where, *v.Min, *v.Max)
	}
	if v.Pattern != "" {
		if _, err := regexp.Compile(v.Pattern); err != nil {
			return fmt.Errorf("%s: pattern is not a valid regexp: %w", where, err)
		}
	}
	return nil
}

// checkValue validates one value against the spec.
//
// enabled selects which half of the rules applies: format and range are checked
// regardless, so a bad value cannot lie dormant in a stopped service and
// surface at the moment someone enables it; Required is checked only when the
// service is enabled, because a stopped service does not need to be fully
// configured.
//
// An empty string on a non-required var means "not set" and skips the type
// check — that is what lets an optional NTP server be left blank and simply
// vanish from the rendered file.
func (v VarSpec) checkValue(where string, val any, enabled bool) error {
	if val == nil || isBlank(val) {
		if v.Required && enabled {
			return fmt.Errorf("%s: required but empty", where)
		}
		return nil
	}

	switch v.Type {
	case TypeString:
		s, err := asString(where, val)
		if err != nil {
			return err
		}
		// No control character belongs in a single-line config value. A newline
		// or carriage return adds a line of its own to the generated file; ESC
		// turns a value that is merely displayed — cat'ing the rendered file, a
		// log line echoing it back — into terminal commands, and the 8-bit CSI
		// form does the same without an ESC byte to grep for.
		//
		// The test is the whole Cc class rather than a list of characters,
		// because a list is only correct until someone finds the one it missed.
		for _, r := range s {
			if unicode.IsControl(r) {
				return fmt.Errorf("%s: must not contain control characters (found %q)", where, r)
			}
		}
		return v.checkLen(where, s)

	case TypeToken:
		s, err := asString(where, val)
		if err != nil {
			return err
		}
		if !tokenRE.MatchString(s) {
			return fmt.Errorf("%s: %q must be alphanumerics, '-' or '_', starting and ending alphanumeric", where, s)
		}
		return v.checkLen(where, s)

	case TypeInt:
		n, err := asInt64(where, val)
		if err != nil {
			return err
		}
		return v.checkRange(where, float64(n))

	case TypeBool:
		if _, ok := val.(bool); !ok {
			return fmt.Errorf("%s: expected a boolean, got %T", where, val)
		}
		return nil

	case TypePort:
		n, err := asInt64(where, val)
		if err != nil {
			return err
		}
		if n < 1 || n > 65535 {
			return fmt.Errorf("%s: port %d is outside 1..65535", where, n)
		}
		return nil

	case TypeIP, TypeIPv4, TypeIPv6:
		s, err := asString(where, val)
		if err != nil {
			return err
		}
		addr, perr := netip.ParseAddr(s)
		if perr != nil {
			return fmt.Errorf("%s: %q is not an IP address", where, s)
		}
		if v.Type == TypeIPv4 && !addr.Is4() {
			return fmt.Errorf("%s: %q is not an IPv4 address", where, s)
		}
		if v.Type == TypeIPv6 && addr.Is4() {
			return fmt.Errorf("%s: %q is not an IPv6 address", where, s)
		}
		return nil

	case TypeCIDR:
		s, err := asString(where, val)
		if err != nil {
			return err
		}
		if _, perr := netip.ParsePrefix(s); perr != nil {
			return fmt.Errorf("%s: %q is not a CIDR prefix", where, s)
		}
		return nil

	case TypeDomain:
		s, err := asString(where, val)
		if err != nil {
			return err
		}
		// The same label-by-label check dns.search gets. A single regexp over
		// the whole string can only constrain the character set, so it accepts
		// "a..b", a trailing '-', and labels of any length — names no resolver
		// will ever answer for. Sharing the check is also what keeps the two
		// places this file spells "a domain" from drifting apart.
		return checkDomainName(where, s)

	case TypeHost:
		s, err := asString(where, val)
		if err != nil {
			return err
		}
		// host is the union of ip and domain, so an address settles it and
		// anything else has to satisfy the domain rules in full.
		if _, perr := netip.ParseAddr(s); perr == nil {
			return nil
		}
		if derr := checkDomainName(where, s); derr != nil {
			return fmt.Errorf("%w — a host is an IP address or a domain name", derr)
		}
		return nil

	case TypePath:
		s, err := asString(where, val)
		if err != nil {
			return err
		}
		if !filepath.IsAbs(s) {
			return fmt.Errorf("%s: %q must be an absolute path", where, s)
		}
		// The same guard the params file's own paths get. It matters more
		// here: a path var arrives as a raw string over gRPC with no TOML
		// parser in front of it, and is then rendered into a service's config
		// file, where a newline would add a line of its own.
		return checkConfiguredPath(where, s)

	case TypeDuration:
		s, err := asString(where, val)
		if err != nil {
			return err
		}
		d, perr := time.ParseDuration(s)
		if perr != nil {
			return fmt.Errorf("%s: %q is not a duration (e.g. \"5s\", \"1500ms\")", where, s)
		}
		// ParseDuration takes a leading '-' without complaint. Zero is left
		// alone because a var may legitimately spell "off" that way, but a
		// negative timeout or interval means nothing anywhere.
		if d < 0 {
			return fmt.Errorf("%s: duration %q must not be negative", where, s)
		}
		return nil

	case TypeEnum:
		s, err := asString(where, val)
		if err != nil {
			return err
		}
		for _, allowed := range v.Values {
			if s == allowed {
				return nil
			}
		}
		return fmt.Errorf("%s: %q is not one of %v", where, s, v.Values)
	}
	return fmt.Errorf("%s: unknown type %q", where, v.Type)
}

// checkLen applies min/max to a string's length.
func (v VarSpec) checkLen(where, s string) error {
	n := float64(len([]rune(s)))
	if v.Min != nil && n < *v.Min {
		return fmt.Errorf("%s: %d characters is shorter than min %v", where, len([]rune(s)), *v.Min)
	}
	if v.Max != nil && n > *v.Max {
		return fmt.Errorf("%s: %d characters exceeds max %v", where, len([]rune(s)), *v.Max)
	}
	if v.Pattern != "" {
		re, err := regexp.Compile(v.Pattern)
		if err != nil {
			return fmt.Errorf("%s: pattern is not a valid regexp: %w", where, err)
		}
		if !re.MatchString(s) {
			return fmt.Errorf("%s: %q does not match pattern %s", where, s, v.Pattern)
		}
	}
	return nil
}

func (v VarSpec) checkRange(where string, n float64) error {
	if v.Min != nil && n < *v.Min {
		return fmt.Errorf("%s: %v is below min %v", where, n, *v.Min)
	}
	if v.Max != nil && n > *v.Max {
		return fmt.Errorf("%s: %v is above max %v", where, n, *v.Max)
	}
	return nil
}

// isBlank treats an empty or whitespace-only string as "not set". Other types
// have no blank form.
func isBlank(val any) bool {
	s, ok := val.(string)
	return ok && strings.TrimSpace(s) == ""
}

func asString(where string, val any) (string, error) {
	s, ok := val.(string)
	if !ok {
		return "", fmt.Errorf("%s: expected a string, got %T", where, val)
	}
	return s, nil
}

// asInt64 accepts only TOML's integer form.
//
// TOML separates 1 from 1.0 and the decoder keeps them apart — int64 against
// float64 — so the distinction is still available here, and it is the last
// point where it is. Accepting a float would store one: the value re-encodes
// as 1.0 and the generated config file says something the service may not take,
// which is the same reason CoerceVars parses the wire form with ParseInt. The
// rule is about the written form, not the magnitude, so 1.0 is refused even
// though it is a whole number — "int" means an integer literal.
func asInt64(where string, val any) (int64, error) {
	switch n := val.(type) {
	case int64:
		return n, nil
	case int:
		return int64(n), nil
	}
	return 0, fmt.Errorf("%s: expected an integer, got %T", where, val)
}

// CoerceVars converts the strings a client sends into the Go types the specs
// declare, ready to be stored and re-encoded as TOML.
//
// Values cross the wire as strings because that is where they end up: every var
// is rendered into a text config file. But TOML is typed, so `port = 443` has to
// be stored as an integer or it round-trips as 443.0 and the generated file says
// something the service may not accept.
//
// An empty string means "not set" and the key is dropped rather than stored as
// an empty value — that is what lets an optional NTP server be cleared and
// simply vanish from the rendered file.
func (p *Params) CoerceVars(service string, vars map[string]string) (map[string]any, error) {
	spec, ok := p.Service[service]
	if !ok {
		return nil, fmt.Errorf("service %q is not declared", service)
	}
	out := make(map[string]any, len(vars))
	var ps problems
	for _, key := range sortedKeys(vars) {
		declared, known := spec.Vars[key]
		if !known {
			ps.addf("service.%s.vars.%s is not declared in the params file", service, key)
			continue
		}
		raw := vars[key]
		if strings.TrimSpace(raw) == "" {
			continue
		}
		where := fmt.Sprintf("service.%s.vars.%s", service, key)
		switch declared.Type {
		case TypeInt, TypePort:
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil {
				ps.addf("%s: %q is not an integer", where, raw)
				continue
			}
			out[key] = n
		case TypeBool:
			b, err := strconv.ParseBool(raw)
			if err != nil {
				ps.addf("%s: %q is not a boolean", where, raw)
				continue
			}
			out[key] = b
		default:
			out[key] = raw
		}
	}
	return out, ps.err()
}

// FormatVars renders stored values as the strings a client receives. It is the
// inverse of CoerceVars, so a client can read, edit one field, and write back
// without the untouched fields changing type on the way through.
func FormatVars(vars map[string]any) map[string]string {
	out := make(map[string]string, len(vars))
	for k, v := range vars {
		switch t := v.(type) {
		case string:
			out[k] = t
		case bool:
			out[k] = strconv.FormatBool(t)
		case int64:
			out[k] = strconv.FormatInt(t, 10)
		case float64:
			// -1 precision keeps 443 as "443" rather than "443.0".
			out[k] = strconv.FormatFloat(t, 'f', -1, 64)
		default:
			out[k] = fmt.Sprint(t)
		}
	}
	return out
}
