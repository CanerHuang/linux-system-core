package monitor

import (
	"context"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"systemcore/internal/config"
	"systemcore/internal/platform"
	"systemcore/internal/subsys/netctl"
)

type CPUUsage struct {
	AvgPercent   float64
	CorePercents []float64
}

type MemoryUsage struct {
	TotalBytes     uint64
	UsedBytes      uint64
	AvailableBytes uint64
	UsedPercent    float64
}

// ResourceSnapshot is one round of resource sampling.
type ResourceSnapshot struct {
	CPU    CPUUsage
	Memory MemoryUsage
	Disks  []DiskUsage
	Uptime time.Duration
	At     time.Time
	// Interfaces are NetworkGet's, in its order.
	Interfaces []InterfaceUsage
}

// ServiceHealth is one [service.*] as last sampled.
type ServiceHealth struct {
	Name   string
	Unit   string
	Active bool
	// LastError is the most recent problem with the service: the health
	// check itself failing, or else the last apply of its configuration
	// (R-16). Empty when both are fine.
	LastError string
	At        time.Time
}

// Sampler runs the two sampling loops and publishes into its hubs.
type Sampler struct {
	p  *config.Params
	sc platform.Systemctl

	Resources *Hub[ResourceSnapshot]
	Services  *Hub[[]ServiceHealth]

	// Interfaces reads every interface's counters, in NetworkGet's order.
	// It is called once a sample, so it must be cheap and must not wait on a
	// change being applied. Nil, the samples have no interfaces.
	Interfaces func() []netctl.Counters

	checkNow chan struct{}

	mu        sync.Mutex
	applyErrs map[string]string
}

func NewSampler(p *config.Params, sc platform.Systemctl) *Sampler {
	return &Sampler{
		p:         p,
		sc:        sc,
		Resources: NewHub[ResourceSnapshot]("resources"),
		Services:  NewHub[[]ServiceHealth]("services"),
		checkNow:  make(chan struct{}, 1),
		applyErrs: map[string]string{},
	}
}

// SetApplyResult records the outcome of applying a service's configuration,
// so ServiceList can say why a unit is down. A nil err clears it.
func (s *Sampler) SetApplyResult(service string, err error) {
	s.mu.Lock()
	if err == nil {
		delete(s.applyErrs, service)
	} else {
		s.applyErrs[service] = err.Error()
	}
	s.mu.Unlock()
}

// ApplyResult returns what SetApplyResult last recorded for service: the
// error's text, or "" after a success or before any apply.
func (s *Sampler) ApplyResult(service string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applyErrs[service]
}

// CheckNow asks the health loop for an extra round right away — after a
// service was started or stopped, the list should not wait a whole
// service_check_interval to show it. Requests coalesce.
func (s *Sampler) CheckNow() {
	select {
	case s.checkNow <- struct{}{}:
	default:
	}
}

// Run samples until ctx ends.
func (s *Sampler) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { s.resourceLoop(ctx) })
	wg.Go(func() { s.healthLoop(ctx) })
	wg.Wait()
}

// firstSample is how soon after start the first snapshot comes. CPU usage
// is a difference between two readings of /proc/stat; this far apart they
// make a usable first figure, and MonitorResource has an answer almost at
// once instead of after a whole cpu_sample_interval.
const firstSample = 200 * time.Millisecond

// resourceLoop publishes a first snapshot firstSample after start, then one
// per cpu_sample_interval, which is also the MonitorResourceStream cadence:
// every sample is pushed, there is no separate push timer.
func (s *Sampler) resourceLoop(ctx context.Context) {
	interval := s.p.Monitor.CPUSampleInterval.AsDuration()
	var st resourceState
	var err error
	if st.cpu, err = readCPUTimes(); err != nil {
		log.Warn().Err(err).Msg("monitor: cannot read cpu times")
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(min(firstSample, interval)):
	}
	s.Resources.Publish(s.sampleResources(&st))
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		s.Resources.Publish(s.sampleResources(&st))
	}
}

// resourceState is what a sample keeps for the next to compare with.
type resourceState struct {
	cpu    []cpuTimes
	ifaces map[string]ifaceSeen
}

// sampleResources never fails as a whole: a part that cannot be read is
// reported as zero, so a broken /proc/meminfo does not also hide the disks.
func (s *Sampler) sampleResources(st *resourceState) ResourceSnapshot {
	prev := st.cpu
	snap := ResourceSnapshot{At: time.Now()}
	cur, err := readCPUTimes()
	if err != nil {
		log.Debug().Err(err).Msg("monitor: cpu read failed")
	} else if len(prev) > 0 {
		snap.CPU.AvgPercent = cpuPercent(prev[0], cur[0])
		// The core count only changes with hotplug; until the next reading
		// lines up again, report the aggregate alone.
		if len(cur) == len(prev) {
			snap.CPU.CorePercents = make([]float64, len(cur)-1)
			for i := 1; i < len(cur); i++ {
				snap.CPU.CorePercents[i-1] = cpuPercent(prev[i], cur[i])
			}
		}
	}
	if snap.Memory, err = readMemory(); err != nil {
		log.Debug().Err(err).Msg("monitor: memory read failed")
	}
	snap.Disks = ReadDisks(s.p)
	for _, d := range snap.Disks {
		if d.Err != nil {
			log.Debug().Err(d.Err).Str("alias", d.Alias).Str("mount", d.Mount).Msg("monitor: disk read failed")
		}
	}
	if snap.Uptime, err = readUptime(); err != nil {
		log.Debug().Err(err).Msg("monitor: uptime read failed")
	}
	if s.Interfaces != nil {
		counters := s.Interfaces()
		snap.Interfaces, st.ifaces = interfaceUsage(counters, time.Now(), st.ifaces)
	}
	if cur != nil {
		st.cpu = cur
	}
	return snap
}

// healthLoop checks every declared service at start and then each
// service_check_interval, plus whenever CheckNow asks.
func (s *Sampler) healthLoop(ctx context.Context) {
	tick := time.NewTicker(s.p.Monitor.ServiceCheckInterval.AsDuration())
	defer tick.Stop()
	for {
		s.Services.Publish(s.sampleHealth(ctx))
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-s.checkNow:
		}
	}
}

func (s *Sampler) sampleHealth(ctx context.Context) []ServiceHealth {
	names := s.p.ServiceNames()
	out := make([]ServiceHealth, 0, len(names))
	s.mu.Lock()
	applyErrs := make(map[string]string, len(s.applyErrs))
	for k, v := range s.applyErrs {
		applyErrs[k] = v
	}
	s.mu.Unlock()
	for _, name := range names {
		unit := s.p.Service[name].Unit
		h := ServiceHealth{Name: name, Unit: unit, At: time.Now(), LastError: applyErrs[name]}
		active, err := s.sc.IsActive(ctx, unit)
		if err != nil {
			if ctx.Err() != nil {
				return out
			}
			h.LastError = err.Error()
		}
		h.Active = active
		out = append(out, h)
	}
	return out
}
