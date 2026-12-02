package daemon

import (
	"slices"

	"github.com/rs/zerolog/log"

	"systemcore/internal/platform"
)

// macRenewer is the part of config.Store checkMachine needs.
type macRenewer interface {
	RenewMACs() ([]string, error)
}

// What the NIC record and the NICs on the host say about the setting.
type verdict int

const (
	// sameMachine: the record and the host share a NIC, or there is no
	// record to go by. The record is written as the host has it.
	sameMachine verdict = iota
	// otherMachine: none of the recorded NICs is on the host, and it has
	// some. Every bridge gets a new mac, then the record is written.
	otherMachine
	// noNICs: the host has no NIC with a permanent address — one whose
	// driver is not loaded yet looks the same — so there is nothing to go
	// by, and the record stays as it is.
	noNICs
)

// judge tells what the recorded permanent addresses and the ones found now
// say. A record that is not there, cannot be read or is empty counts as none.
func judge(recorded, found []string) verdict {
	switch {
	case len(found) == 0:
		return noNICs
	case len(recorded) == 0:
		return sameMachine
	}
	for _, mac := range recorded {
		if slices.Contains(found, mac) {
			return sameMachine
		}
	}
	return otherMachine
}

// checkMachine tells, before the startup converge, whether the setting has
// come to another machine with a disk or VM image copied whole: then none of
// the physical NICs the record has is here. Every bridge gets a new mac in
// the setting file, so the copy's bridges do not answer with the original's
// addresses. Nothing here stops the start: what cannot be read or written is
// logged.
func checkMachine(links func() ([]platform.Link, error), store macRenewer, rec *platform.NICRecord) {
	all, err := links()
	if err != nil {
		log.Error().Err(err).Msg("daemon: cannot list the links to check the NICs against the record; not checking")
		return
	}
	found := platform.PermanentMACs(all)
	recorded, exists, err := rec.Load()
	if err != nil {
		log.Error().Err(err).Str("file", rec.Path()).Msg("daemon: the NIC record cannot be read; taking it as none")
		recorded, exists = nil, false
	}
	switch judge(recorded, found) {
	case noNICs:
		return
	case otherMachine:
		renewed, err := store.RenewMACs()
		if err != nil {
			// The record stays as it is, so the next start tries again.
			log.Error().Err(err).Strs("recorded", recorded).Strs("found", found).
				Msg("daemon: none of the recorded NICs is on this host, and the bridges could not be given new macs")
			return
		}
		ev := log.Warn()
		if len(renewed) == 0 {
			ev = log.Info()
		}
		ev.Strs("recorded", recorded).Strs("found", found).Strs("bridges", renewed).
			Msg("daemon: none of the NICs the setting was made with is on this host; taking it for another machine and giving every bridge a new mac")
	}
	if exists && slices.Equal(recorded, found) {
		return
	}
	if err := rec.Save(found); err != nil {
		log.Error().Err(err).Str("file", rec.Path()).Msg("daemon: the NIC record cannot be written")
	}
}
