package server

import (
	"maps"
	"slices"

	"google.golang.org/protobuf/types/known/timestamppb"

	"systemcore/internal/config"
	"systemcore/internal/monitor"
	"systemcore/internal/subsys/fwctl"
	"systemcore/internal/subsys/netctl"
	api "systemcore/pkg/api/v1"
)

// Every protobuf ↔ domain conversion lives here, so a proto change touches
// this file and the handler that uses the new field, nothing else.

func interfacesToPB(states []netctl.InterfaceState) []*api.NetworkInterface {
	out := make([]*api.NetworkInterface, len(states))
	for i, st := range states {
		out[i] = &api.NetworkInterface{
			Name:          st.Name,
			Device:        st.Device,
			Ips:           slices.Clone(st.IPs),
			Mtu:           int32(st.MTU),
			MtuSetting:    int32(st.MTUSetting),
			OperStatus:    st.OperStatus,
			Control:       st.Control,
			AdminUp:       st.AdminUp,
			Carrier:       st.Carrier,
			Kind:          st.Kind,
			Parent:        st.Parent,
			VlanId:        uint32(st.VlanID),
			Ports:         slices.Clone(st.Ports),
			Managed:       st.Managed,
			DeviceKind:    st.DeviceKind,
			Enabled:       st.Enabled,
			IpForward:     uint32Of(st.IPForward),
			AcceptRa:      uint32Of(st.AcceptRA),
			DisableIpv6:   uint32Of(st.DisableIPv6),
			Mac:           st.MAC,
			Autoneg:       st.Autoneg,
			LinkSpeedMbps: uint32(st.LinkSpeed),
			LinkDuplex:    st.LinkDuplex,
			LinkModes:     slices.Clone(st.LinkModes),
		}
		if st.Speed != 0 {
			speed := uint32(st.Speed)
			out[i].Speed = &speed
		}
		if st.Duplex != "" {
			duplex := st.Duplex
			out[i].Duplex = &duplex
		}
	}
	return out
}

// uint32Of and intOf carry a kernel parameter between the setting and the
// proto, nil (not written) staying nil.
func uint32Of(v *int) *uint32 {
	if v == nil {
		return nil
	}
	u := uint32(*v)
	return &u
}

func intOf(v *uint32) *int {
	if v == nil {
		return nil
	}
	i := int(*v)
	return &i
}

func networkToPB(p *config.Params, states []netctl.InterfaceState) *api.NetworkState {
	kind := func(k config.KindLimit) *api.NetworkKindLimit {
		return &api.NetworkKindLimit{Max: uint32(k.Max), Control: k.Controlled()}
	}
	return &api.NetworkState{
		Interfaces: interfacesToPB(states),
		Limits: &api.NetworkLimits{
			Vlan:          kind(p.Network.Vlan),
			Bridge:        kind(p.Network.Bridge),
			DiscoverKinds: slices.Clone(p.Network.Discover.Kinds),
			DiscoverHide:  slices.Clone(p.Network.Discover.Hide),
		},
	}
}

func routesToPB(routes []config.SettingRoute) []*api.Route {
	out := make([]*api.Route, len(routes))
	for i, r := range routes {
		out[i] = &api.Route{Destination: r.Destination, Gateway: r.Gateway, Interface: r.Interface, Metric: uint32(r.Metric)}
	}
	return out
}

func routesFromPB(routes []*api.Route) []config.SettingRoute {
	out := make([]config.SettingRoute, len(routes))
	for i, r := range routes {
		out[i] = config.SettingRoute{Destination: r.GetDestination(), Gateway: r.GetGateway(), Interface: r.GetInterface(),
			Metric: int64(r.GetMetric())}
	}
	return out
}

// firewallState is the string the API has for what fwctl says the filter is.
func firewallState(st fwctl.State) string {
	switch st {
	case fwctl.StateInPlace:
		return "in_place"
	case fwctl.StatePartial:
		return "partial"
	case fwctl.StateUnprotected:
		return "unprotected"
	case fwctl.StateOff:
		return "off"
	}
	return ""
}

func firewallToPB(p *config.Params, s *config.Setting, st fwctl.Status) *api.FirewallState {
	fw := p.Firewall
	out := &api.FirewallState{
		Enabled:      s.Firewall.Enabled,
		State:        firewallState(st.State),
		LastError:    st.LastError,
		Control:      fw.Control,
		ForwardLimit: &api.FirewallRuleLimit{Max: uint32(fw.Forward.Max), Control: fw.Forward.Controlled(), Interfaces: slices.Clone(fw.Forward.Interfaces)},
		DnatLimit:    &api.FirewallRuleLimit{Max: uint32(fw.Dnat.Max), Control: fw.Dnat.Controlled(), Ports: portRangesToPB(fw.Dnat.PortRanges())},
		SnatLimit:    &api.FirewallRuleLimit{Max: uint32(fw.Snat.Max), Control: fw.Snat.Controlled(), Interfaces: slices.Clone(fw.Snat.Interfaces)},
	}
	for _, sk := range st.Skipped {
		out.Skipped = append(out.Skipped, &api.FirewallSkippedRule{Kind: sk.Kind, Name: sk.Name, Family: sk.Family, Reason: sk.Reason})
	}
	for _, name := range p.InputNames() {
		spec := p.Firewall.Input[name]
		cur := s.Firewall.Input[name]
		r := &api.FirewallRule{
			Name:              name,
			Protocol:          spec.Protocol,
			Port:              uint32(spec.Port),
			Control:           spec.Control,
			Enabled:           cur.Enabled,
			Sources:           slices.Clone(cur.Sources),
			Interfaces:        slices.Clone(cur.Interfaces),
			AllowedInterfaces: slices.Clone(spec.Interfaces),
		}
		if spec.Ranged() {
			r.Port, r.PortEnd, r.AllowedPorts = uint32(cur.Port), uint32(cur.PortEnd), portRangesToPB(spec.PortRanges())
		}
		out.Rules = append(out.Rules, r)
	}
	for _, name := range slices.Sorted(maps.Keys(s.Firewall.Forward)) {
		r := s.Firewall.Forward[name]
		out.Forwards = append(out.Forwards, &api.FirewallForward{Name: name, Enabled: r.Enabled, InInterface: r.In,
			OutInterface: r.Out, Sources: slices.Clone(r.Sources), Destinations: slices.Clone(r.Destinations),
			Protocol: r.Protocol, Port: uint32(r.Port), PortEnd: uint32(r.PortEnd)})
	}
	for _, name := range slices.Sorted(maps.Keys(s.Firewall.Dnat)) {
		r := s.Firewall.Dnat[name]
		out.Dnats = append(out.Dnats, &api.FirewallDnat{Name: name, Enabled: r.Enabled, InInterface: r.In,
			Protocol: r.Protocol, Port: uint32(r.Port), PortEnd: uint32(r.PortEnd), To: r.To, ToPort: uint32(r.ToPort),
			Sources: slices.Clone(r.Sources)})
	}
	for _, name := range slices.Sorted(maps.Keys(s.Firewall.Snat)) {
		r := s.Firewall.Snat[name]
		out.Snats = append(out.Snats, &api.FirewallSnat{Name: name, Enabled: r.Enabled, OutInterface: r.Out,
			Sources: slices.Clone(r.Sources), To: r.To})
	}
	return out
}

func portRangesToPB(ranges []config.PortRange) []*api.PortRange {
	out := make([]*api.PortRange, len(ranges))
	for i, r := range ranges {
		out[i] = &api.PortRange{Start: uint32(r.Start), End: uint32(r.End)}
	}
	return out
}

func dnsToPB(s *config.Setting) *api.DNSState {
	return &api.DNSState{Nameservers: slices.Clone(s.DNS.Nameservers), Search: slices.Clone(s.DNS.Search)}
}

// servicesToPB merges the sampled health with the declared and desired state.
// A service the sampler has not reached yet is reported inactive with no
// timestamp rather than left out, so the list always has one row per
// [service.*].
func servicesToPB(p *config.Params, s *config.Setting, health []monitor.ServiceHealth) []*api.ServiceStatus {
	byName := make(map[string]monitor.ServiceHealth, len(health))
	for _, h := range health {
		byName[h.Name] = h
	}
	var out []*api.ServiceStatus
	for _, name := range p.ServiceNames() {
		out = append(out, serviceToPB(p, s, name, byName[name]))
	}
	return out
}

func serviceToPB(p *config.Params, s *config.Setting, name string, h monitor.ServiceHealth) *api.ServiceStatus {
	spec := p.Service[name]
	st := &api.ServiceStatus{
		Name:      name,
		Unit:      spec.Unit,
		Enabled:   s.Service[name].Enabled,
		Active:    h.Active,
		Control:   spec.Control,
		LastError: h.LastError,
	}
	if !h.At.IsZero() {
		st.At = timestamppb.New(h.At)
	}
	return st
}

func varSpecsToPB(specs map[string]config.VarSpec) map[string]*api.VarSpec {
	out := make(map[string]*api.VarSpec, len(specs))
	for key, v := range specs {
		out[key] = &api.VarSpec{
			Type:     v.Type,
			Required: v.Required,
			Min:      v.Min,
			Max:      v.Max,
			Values:   slices.Clone(v.Values),
		}
	}
	return out
}

func resourcesToPB(r monitor.ResourceSnapshot) *api.ResourceSnapshot {
	out := &api.ResourceSnapshot{
		Cpu: &api.CPUUsage{AvgPercent: r.CPU.AvgPercent, CorePercents: slices.Clone(r.CPU.CorePercents)},
		Memory: &api.MemoryUsage{
			TotalBytes:     r.Memory.TotalBytes,
			UsedBytes:      r.Memory.UsedBytes,
			AvailableBytes: r.Memory.AvailableBytes,
			UsedPercent:    r.Memory.UsedPercent,
		},
		UptimeSeconds: uint64(r.Uptime.Seconds()),
		At:            timestamppb.New(r.At),
	}
	for _, d := range r.Disks {
		out.Disks = append(out.Disks, &api.DiskUsage{
			Alias:       d.Alias,
			Mount:       d.Mount,
			TotalBytes:  d.TotalBytes,
			UsedBytes:   d.UsedBytes,
			UsedPercent: d.UsedPercent,
		})
	}
	for _, u := range r.Interfaces {
		out.Interfaces = append(out.Interfaces, &api.InterfaceUsage{
			Name:            u.Name,
			RxBytes:         u.Counters.RxBytes,
			TxBytes:         u.Counters.TxBytes,
			RxPackets:       u.Counters.RxPackets,
			TxPackets:       u.Counters.TxPackets,
			RxErrors:        u.Counters.RxErrors,
			TxErrors:        u.Counters.TxErrors,
			RxDropped:       u.Counters.RxDropped,
			TxDropped:       u.Counters.TxDropped,
			RxBytesPerSec:   u.RxBytesPerSec,
			TxBytesPerSec:   u.TxBytesPerSec,
			RxPacketsPerSec: u.RxPacketsPerSec,
			TxPacketsPerSec: u.TxPacketsPerSec,
			Carrier:         u.Carrier,
			DeviceKind:      u.DeviceKind,
			SpeedMbps:       uint32(u.SpeedMbps),
			MonitorOnly:     u.MonitorOnly,
		})
	}
	return out
}

func resetActionToPB(name string, spec config.ResetSpec) *api.ResetAction {
	return &api.ResetAction{
		Name:         name,
		StopServices: slices.Clone(spec.StopServices),
		Targets:      slices.Clone(spec.Targets),
		Reboot:       spec.Reboot,
	}
}
