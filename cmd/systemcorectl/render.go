package main

import (
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	api "systemcore/pkg/api/v1"
)

// table writes rows under header, columns aligned. An empty cell is shown as
// "-" so the columns still line up and nothing reads as missing.
func table(w io.Writer, header []string, rows [][]string) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, strings.Join(header, "\t"))
	for _, row := range rows {
		cells := make([]string, len(row))
		for i, cell := range row {
			if cell == "" {
				cell = "-"
			}
			cells[i] = cell
		}
		fmt.Fprintln(tw, strings.Join(cells, "\t"))
	}
	tw.Flush()
}

func section(w io.Writer, name string) { fmt.Fprintf(w, "\n== %s\n", name) }

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func list(items []string) string { return strings.Join(items, ", ") }

// kindOf is what an interface is: the VLAN or bridge the setting makes it, or
// what the kernel says a device of its own is.
func kindOf(ifc *api.NetworkInterface) string {
	if ifc.GetKind() != "" {
		return ifc.GetKind()
	}
	return ifc.GetDeviceKind()
}

// linkOf sums up admin state, carrier and presence.
func linkOf(ifc *api.NetworkInterface) string {
	switch {
	case ifc.GetOperStatus() == "notpresent":
		return "absent"
	case !ifc.GetAdminUp():
		return "down"
	case !ifc.GetCarrier():
		return "no carrier"
	}
	return "up"
}

// topologyOf describes a VLAN's parent and id, or a bridge's ports.
func topologyOf(ifc *api.NetworkInterface) string {
	switch {
	case ifc.GetParent() != "":
		return fmt.Sprintf("vlan %d on %s", ifc.GetVlanId(), ifc.GetParent())
	case len(ifc.GetPorts()) > 0:
		return "ports " + list(ifc.GetPorts())
	}
	return ""
}

func mtuOf(ifc *api.NetworkInterface) string {
	if ifc.GetMtu() == 0 {
		return ""
	}
	return strconv.Itoa(int(ifc.GetMtu()))
}

// confOf is one kernel parameter as the setting has it: "" when it is left
// to the kernel.
func confOf(v *uint32) string {
	if v == nil {
		return ""
	}
	return strconv.FormatUint(uint64(*v), 10)
}

// mtuSettingOf is the setting's mtu, "" (shown "-") when it leaves the MTU
// alone.
func mtuSettingOf(ifc *api.NetworkInterface) string {
	if ifc.GetMtuSetting() == 0 {
		return ""
	}
	return strconv.Itoa(int(ifc.GetMtuSetting()))
}

// kernelOf lists the kernel parameters the setting has for an interface.
func kernelOf(ifc *api.NetworkInterface) string {
	var set []string
	for _, p := range []struct {
		name string
		v    *uint32
	}{{"ip_forward", ifc.IpForward}, {"accept_ra", ifc.AcceptRa}, {"disable_ipv6", ifc.DisableIpv6}} {
		if p.v != nil {
			set = append(set, p.name+"="+confOf(p.v))
		}
	}
	return strings.Join(set, " ")
}

// printInterfaces shows the main columns; printInterfacesWide every field.
func printInterfaces(w io.Writer, ifcs []*api.NetworkInterface) {
	rows := make([][]string, len(ifcs))
	for i, ifc := range ifcs {
		rows[i] = []string{ifc.GetName(), kindOf(ifc), yesNo(ifc.GetManaged()), yesNo(ifc.GetEnabled()),
			linkOf(ifc), mtuOf(ifc), list(ifc.GetIps()), topologyOf(ifc), kernelOf(ifc)}
	}
	table(w, []string{"NAME", "TYPE", "MANAGED", "ENABLED", "LINK", "MTU", "ADDRESSES", "TOPOLOGY", "KERNEL"}, rows)
}

func printInterfacesWide(w io.Writer, ifcs []*api.NetworkInterface) {
	rows := make([][]string, len(ifcs))
	for i, ifc := range ifcs {
		vlan := ""
		if ifc.GetVlanId() != 0 {
			vlan = strconv.Itoa(int(ifc.GetVlanId()))
		}
		rows[i] = []string{ifc.GetName(), ifc.GetDevice(), ifc.GetKind(), ifc.GetDeviceKind(),
			yesNo(ifc.GetManaged()), yesNo(ifc.GetEnabled()), yesNo(ifc.GetControl()),
			yesNo(ifc.GetAdminUp()), yesNo(ifc.GetCarrier()), ifc.GetOperStatus(), mtuOf(ifc), mtuSettingOf(ifc), ifc.GetMac(),
			list(ifc.GetIps()), ifc.GetParent(), vlan, list(ifc.GetPorts()),
			confOf(ifc.IpForward), confOf(ifc.AcceptRa), confOf(ifc.DisableIpv6),
			linkSetting(ifc), linkNow(ifc), list(ifc.GetLinkModes())}
	}
	table(w, []string{"NAME", "DEVICE", "KIND", "DEVICE KIND", "MANAGED", "ENABLED", "CONTROL",
		"ADMIN UP", "CARRIER", "OPER", "MTU", "MTU SETTING", "MAC", "ADDRESSES", "PARENT", "VLAN", "PORTS",
		"IP FORWARD", "ACCEPT RA", "DISABLE IPV6", "LINK SETTING", "LINK", "LINK MODES"}, rows)
}

func printLimits(w io.Writer, l *api.NetworkLimits) {
	if l == nil {
		return
	}
	kind := func(name string, k *api.NetworkKindLimit) string {
		if k.GetMax() == 0 {
			return name + ": not available"
		}
		s := fmt.Sprintf("%s: up to %d", name, k.GetMax())
		if !k.GetControl() {
			s += ", not changeable over the API"
		}
		return s
	}
	kinds := "every kind"
	if len(l.GetDiscoverKinds()) > 0 {
		kinds = list(l.GetDiscoverKinds())
	}
	fmt.Fprintf(w, "\n%s; %s\n", kind("vlan", l.GetVlan()), kind("bridge", l.GetBridge()))
	fmt.Fprintf(w, "devices listed: %s", kinds)
	if len(l.GetDiscoverHide()) > 0 {
		fmt.Fprintf(w, "; hidden: %s", list(l.GetDiscoverHide()))
	}
	fmt.Fprintln(w)
}

func printRoutes(w io.Writer, routes []*api.Route) {
	rows := make([][]string, len(routes))
	for i, r := range routes {
		metric := ""
		if r.GetMetric() != 0 {
			metric = strconv.FormatUint(uint64(r.GetMetric()), 10)
		}
		rows[i] = []string{r.GetDestination(), r.GetGateway(), r.GetInterface(), metric}
	}
	table(w, []string{"DESTINATION", "GATEWAY", "INTERFACE", "METRIC"}, rows)
}

func printFirewall(w io.Writer, fw *api.FirewallState) {
	state := "off"
	if fw.GetEnabled() {
		state = "on"
	}
	fmt.Fprintf(w, "firewall %s (changeable over the API: %s)\n", state, yesNo(fw.GetControl()))
	fmt.Fprintf(w, "in force %s\n", firewallStateText(fw))
	if skipped := fw.GetSkipped(); len(skipped) > 0 {
		rows := make([][]string, len(skipped))
		for i, sk := range skipped {
			rows[i] = []string{sk.GetKind(), sk.GetName(), sk.GetFamily(), sk.GetReason()}
		}
		table(w, []string{"NOT INSTALLED", "NAME", "FAMILY", "REASON"}, rows)
	}
	if lines := otherErrors(fw); len(lines) > 0 {
		fmt.Fprintf(w, "last error:\n")
		for _, line := range lines {
			fmt.Fprintf(w, "  %s\n", line)
		}
	}
	rows := make([][]string, len(fw.GetRules()))
	for i, r := range fw.GetRules() {
		port := ""
		if r.GetPort() != 0 {
			port = portText(r.GetPort(), r.GetPortEnd())
		}
		if len(r.GetAllowedPorts()) > 0 {
			port = strings.TrimSpace(port + " (of " + rangesText(r.GetAllowedPorts()) + ")")
		}
		ifcs := list(r.GetInterfaces())
		switch {
		case ifcs != "":
		case len(r.GetAllowedInterfaces()) > 0:
			ifcs = "any of " + list(r.GetAllowedInterfaces())
		default:
			ifcs = "any"
		}
		rows[i] = []string{r.GetName(), r.GetProtocol(), port, yesNo(r.GetEnabled()), sourcesText(r.GetSources()), ifcs,
			yesNo(r.GetControl())}
	}
	table(w, []string{"RULE", "PROTOCOL", "PORT", "ENABLED", "SOURCES", "INTERFACES", "CONTROL"}, rows)

	section(w, "forward ("+limitText(fw.GetForwardLimit(), "interfaces")+")")
	rows = make([][]string, len(fw.GetForwards()))
	for i, r := range fw.GetForwards() {
		port := ""
		if r.GetPort() != 0 {
			port = portText(r.GetPort(), r.GetPortEnd())
		}
		rows[i] = []string{r.GetName(), yesNo(r.GetEnabled()), anyIfEmpty(r.GetInInterface()), anyIfEmpty(r.GetOutInterface()),
			sourcesText(r.GetSources()), sourcesText(r.GetDestinations()), anyIfEmpty(r.GetProtocol()), port}
	}
	table(w, []string{"NAME", "ENABLED", "IN", "OUT", "SOURCES", "DESTINATIONS", "PROTOCOL", "PORT"}, rows)

	section(w, "dnat ("+limitText(fw.GetDnatLimit(), "ports")+")")
	rows = make([][]string, len(fw.GetDnats()))
	for i, r := range fw.GetDnats() {
		to := r.GetTo()
		if r.GetToPort() != 0 {
			to = net.JoinHostPort(to, strconv.Itoa(int(r.GetToPort())))
		}
		rows[i] = []string{r.GetName(), yesNo(r.GetEnabled()), anyIfEmpty(r.GetInInterface()), r.GetProtocol(),
			portText(r.GetPort(), r.GetPortEnd()), to, sourcesText(r.GetSources())}
	}
	table(w, []string{"NAME", "ENABLED", "IN", "PROTOCOL", "PORT", "TO", "SOURCES"}, rows)

	section(w, "snat ("+limitText(fw.GetSnatLimit(), "interfaces")+")")
	rows = make([][]string, len(fw.GetSnats()))
	for i, r := range fw.GetSnats() {
		to := r.GetTo()
		if to == "" {
			to = "the interface's own address"
		}
		rows[i] = []string{r.GetName(), yesNo(r.GetEnabled()), r.GetOutInterface(), sourcesText(r.GetSources()), to}
	}
	table(w, []string{"NAME", "ENABLED", "OUT", "SOURCES", "TO"}, rows)
}

// otherErrors is the last error's lines that are not about a rule the table of
// rules that are not installed has.
func otherErrors(fw *api.FirewallState) []string {
	if fw.GetLastError() == "" {
		return nil
	}
	listed := map[string]bool{}
	for _, sk := range fw.GetSkipped() {
		listed[fmt.Sprintf("%s: firewall.%s.%s is not installed: %s", sk.GetFamily(), sk.GetKind(), sk.GetName(), sk.GetReason())] = true
	}
	return slices.DeleteFunc(strings.Split(fw.GetLastError(), "\n"), func(line string) bool { return listed[line] })
}

// firewallStateText says what the filter on the host is, which the switch of
// the setting does not.
func firewallStateText(fw *api.FirewallState) string {
	switch fw.GetState() {
	case "in_place":
		if fw.GetLastError() != "" {
			return "yes: policies DROP, but the last apply was not carried through; the chains it did not get to are as they were"
		}
		return "yes: policies DROP, every rule of the setting installed"
	case "partial":
		text := fmt.Sprintf("partly: policies DROP, %d of the setting's rules not installed", len(fw.GetSkipped()))
		if len(otherErrors(fw)) > 0 {
			text += ", and the last apply was not carried through"
		}
		return text
	case "unprotected":
		return "NO: the firewall is on in the setting, and its filter is not in place"
	case "off":
		return "off in the setting"
	case "":
		if fw.GetLastError() != "" {
			return "cannot be confirmed: the last apply failed, and the host could not be asked what its filter is"
		}
		return "not known: nothing applied yet, or an older daemon"
	}
	return fw.GetState()
}

// sourcesText is a source or destination list; empty is every address.
func sourcesText(items []string) string {
	if len(items) == 0 {
		return "any"
	}
	return list(items)
}

func anyIfEmpty(s string) string {
	if s == "" {
		return "any"
	}
	return s
}

func portText(port, end uint32) string {
	if end == 0 || end == port {
		return strconv.Itoa(int(port))
	}
	return fmt.Sprintf("%d-%d", port, end)
}

func rangesText(ranges []*api.PortRange) string {
	parts := make([]string, len(ranges))
	for i, r := range ranges {
		parts[i] = portText(r.GetStart(), r.GetEnd())
	}
	return strings.Join(parts, ", ")
}

// limitText sums up a rule kind's limit: how many, whether the API may
// change them, and the list of interfaces or ports they may use.
func limitText(l *api.FirewallRuleLimit, what string) string {
	if l.GetMax() == 0 {
		return "not available"
	}
	out := fmt.Sprintf("up to %d", l.GetMax())
	if !l.GetControl() {
		out += ", not changeable over the API"
	}
	switch {
	case what == "ports" && len(l.GetPorts()) > 0:
		out += "; ports " + rangesText(l.GetPorts())
	case what == "interfaces" && len(l.GetInterfaces()) > 0:
		out += "; interfaces " + list(l.GetInterfaces())
	}
	return out
}

func printDNS(w io.Writer, d *api.DNSState) {
	table(w, []string{"NAMESERVERS", "SEARCH"}, [][]string{{list(d.GetNameservers()), list(d.GetSearch())}})
}

// printServices shows ENABLED, the setting's value, only for a service the
// daemon starts and stops: one with control = false has none, and "no" would
// read as switched off.
func printServices(w io.Writer, services []*api.ServiceStatus) {
	rows := make([][]string, len(services))
	for i, s := range services {
		enabled := ""
		if s.GetControl() {
			enabled = yesNo(s.GetEnabled())
		}
		rows[i] = []string{s.GetName(), s.GetUnit(), enabled, yesNo(s.GetActive()),
			yesNo(s.GetControl()), s.GetLastError()}
	}
	table(w, []string{"SERVICE", "UNIT", "ENABLED", "ACTIVE", "CONTROL", "LAST ERROR"}, rows)
}

func printServiceConfig(w io.Writer, sc *api.ServiceConfig) {
	keys := slices.Sorted(maps.Keys(sc.GetSpecs()))
	rows := make([][]string, len(keys))
	for i, key := range keys {
		spec := sc.GetSpecs()[key]
		accepts := list(spec.GetValues())
		switch {
		case spec.Min != nil && spec.Max != nil:
			accepts = fmt.Sprintf("%g..%g", spec.GetMin(), spec.GetMax())
		case spec.Min != nil:
			accepts = fmt.Sprintf(">= %g", spec.GetMin())
		case spec.Max != nil:
			accepts = fmt.Sprintf("<= %g", spec.GetMax())
		}
		rows[i] = []string{key, sc.GetVars()[key], spec.GetType(), yesNo(spec.GetRequired()), accepts}
	}
	fmt.Fprintf(w, "service %s\n", sc.GetName())
	table(w, []string{"VAR", "VALUE", "TYPE", "REQUIRED", "ACCEPTS"}, rows)
}

func printResources(w io.Writer, r *api.ResourceSnapshot) {
	cores := make([]string, len(r.GetCpu().GetCorePercents()))
	for i, p := range r.GetCpu().GetCorePercents() {
		cores[i] = fmt.Sprintf("%.1f", p)
	}
	m := r.GetMemory()
	fmt.Fprintf(w, "cpu     %.1f%%", r.GetCpu().GetAvgPercent())
	if len(cores) > 0 {
		fmt.Fprintf(w, " (cores %s)", strings.Join(cores, " "))
	}
	fmt.Fprintf(w, "\nmemory  %s of %s used (%.1f%%), %s available\n",
		size(m.GetUsedBytes()), size(m.GetTotalBytes()), m.GetUsedPercent(), size(m.GetAvailableBytes()))
	fmt.Fprintf(w, "uptime  %s\n", uptime(r.GetUptimeSeconds()))
	if len(r.GetDisks()) > 0 {
		rows := make([][]string, len(r.GetDisks()))
		for i, d := range r.GetDisks() {
			rows[i] = []string{d.GetAlias(), d.GetMount(), size(d.GetUsedBytes()), size(d.GetTotalBytes()),
				fmt.Sprintf("%.1f%%", d.GetUsedPercent())}
		}
		fmt.Fprintln(w)
		table(w, []string{"DISK", "MOUNT", "USED", "SIZE", "USE"}, rows)
	}
	printInterfaceUsage(w, r.GetInterfaces())
}

// printInterfaceUsage shows each interface's rates, totals, and the errors
// and drops as received/sent.
func printInterfaceUsage(w io.Writer, ifcs []*api.InterfaceUsage) {
	if len(ifcs) == 0 {
		return
	}
	rows := make([][]string, len(ifcs))
	for i, u := range ifcs {
		name := u.GetName()
		if u.GetMonitorOnly() {
			name += " (traffic only)"
		}
		speed := ""
		if u.GetSpeedMbps() != 0 {
			speed = fmt.Sprintf("%d Mb/s", u.GetSpeedMbps())
		}
		rows[i] = []string{name, u.GetDeviceKind(), linkUp(u.GetCarrier(), u.GetDeviceKind()), speed,
			perSec(u.GetRxBytesPerSec(), u.GetRxPacketsPerSec()),
			perSec(u.GetTxBytesPerSec(), u.GetTxPacketsPerSec()), size(u.GetRxBytes()), size(u.GetTxBytes()),
			fmt.Sprintf("%d/%d", u.GetRxErrors(), u.GetTxErrors()), fmt.Sprintf("%d/%d", u.GetRxDropped(), u.GetTxDropped())}
	}
	fmt.Fprintln(w)
	table(w, []string{"INTERFACE", "KIND", "LINK", "SPEED", "RX RATE", "TX RATE", "RX TOTAL", "TX TOTAL",
		"ERRORS RX/TX", "DROPPED RX/TX"}, rows)
}

// linkUp is the carrier of a device that is there, and nothing for one that
// is not.
func linkUp(carrier bool, kind string) string {
	if kind == "" {
		return ""
	}
	if carrier {
		return "up"
	}
	return "down"
}

// linkSetting is a NIC's speed setting: "auto", "auto 1000/full",
// "100/full forced", or nothing when it is left alone.
func linkSetting(ifc *api.NetworkInterface) string {
	if ifc.Autoneg == nil {
		return ""
	}
	mode := ""
	if ifc.Speed != nil {
		mode = fmt.Sprintf("%d/%s", ifc.GetSpeed(), ifc.GetDuplex())
	}
	switch {
	case ifc.GetAutoneg() && mode == "":
		return "auto"
	case ifc.GetAutoneg():
		return "auto " + mode
	}
	return mode + " forced"
}

// linkNow is the speed and duplex a NIC's link runs at.
func linkNow(ifc *api.NetworkInterface) string {
	if ifc.GetLinkSpeedMbps() == 0 {
		return ""
	}
	return fmt.Sprintf("%d/%s", ifc.GetLinkSpeedMbps(), ifc.GetLinkDuplex())
}

// perSec is a byte rate and a packet rate, as in "1.2 MiB/s 830 p/s".
func perSec(bytes, packets float64) string {
	return fmt.Sprintf("%s/s %.0f p/s", size(uint64(bytes)), packets)
}

func printResets(w io.Writer, actions []*api.ResetAction) {
	rows := make([][]string, len(actions))
	for i, a := range actions {
		then := "restart the services"
		if a.GetReboot() {
			then = "reboot"
		}
		rows[i] = []string{a.GetName(), list(a.GetStopServices()), list(a.GetTargets()), then}
	}
	table(w, []string{"RESET", "STOPS", "DELETES", "THEN"}, rows)
}

func size(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func uptime(seconds uint64) string {
	d := time.Duration(seconds) * time.Second
	days := d / (24 * time.Hour)
	d -= days * 24 * time.Hour
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, d/time.Hour, d%time.Hour/time.Minute)
	}
	return fmt.Sprintf("%dh %dm", d/time.Hour, d%time.Hour/time.Minute)
}
