// Command systemcore is the management-plane daemon: it owns the box's
// network, firewall, DNS, hostname, time zone and services, and exposes them
// over gRPC.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"systemcore/internal/config"
	"systemcore/internal/daemon"
	"systemcore/pkg/version"
)

func main() {
	configPath := flag.String("config", "conf/systemcore.toml", "read-only params file")
	settingPath := flag.String("setting", "/opt/systemcore/running/config/systemcore-setting.toml", "writable setting file")
	showVersion := flag.Bool("version", false, "print version and exit")
	check := flag.Bool("check", false, "load and validate --config and --setting, check what on this host would stop a start, "+
		"and exit: 0 when the daemon can start, 1 when it cannot; nothing is written or changed")
	sshConn := flag.String("ssh-connection", "", "with -check: an SSH connection to this host, as SSH_CONNECTION has it, "+
		"to say whether its local address stays and a route back to its peer does")
	release := flag.Bool("release", false, "give back what the network takeover took, as the takeover record in [paths] state_dir has it, "+
		"and exit; nothing is started, and the network is handed back at the next boot")
	flag.Parse()

	switch {
	case *showVersion:
		fmt.Println(version.Detailed())
		return
	case *check && *release:
		fmt.Fprintln(os.Stderr, "-check and -release are two different runs; give one of them")
		os.Exit(2)
	case *check:
		conn, err := parseSSHConnection(*sshConn)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		quietLogging()
		os.Exit(runCheck(context.Background(), *configPath, *settingPath, conn, os.Stdout))
	case *release:
		quietLogging()
		os.Exit(runRelease(context.Background(), *configPath, os.Stdout))
	}
	setupLogging()
	log.Info().Str("version", version.Info()).Str("config", *configPath).Str("setting", *settingPath).
		Msg("systemcore starting")

	store, err := config.New(*configPath, *settingPath)
	if err != nil {
		fatalLoad(err)
	}
	setLevel(store.Params().Log.Level)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := daemon.Run(ctx, store); err != nil {
		log.Error().Err(err).Msg("systemcore stopped")
		os.Exit(1)
	}
	log.Info().Msg("systemcore stopped")
}

// fatalLoad logs why the configuration did not load, and exits. With several
// problems each gets an ERROR line of its own and the FTL line says how many;
// a single one is the FTL line alone.
func fatalLoad(err error) {
	list, n := config.List(err)
	if n == 1 {
		log.Fatal().Err(err).Msg("load configuration")
	}
	for _, problem := range list {
		log.Error().Err(problem).Msg("load configuration")
	}
	if more := n - len(list); more > 0 {
		log.Error().Msgf("… and %d more problems", more)
	}
	log.Fatal().Int("problems", n).Msg("load configuration")
}

// setupLogging writes zerolog's console format with UTC millisecond
// timestamps. Colour is only used on a terminal: under systemd stdout is
// appended to a log file, where escape codes would only be noise.
func setupLogging() {
	zerolog.TimeFieldFormat = zerolog.TimeFormatUnixMs
	zerolog.TimestampFunc = func() time.Time { return time.Now().UTC() }
	out := zerolog.ConsoleWriter{
		Out:          os.Stdout,
		TimeFormat:   "2006-01-02T15:04:05.000Z",
		TimeLocation: time.UTC,
		NoColor:      !isTerminal(os.Stdout),
	}
	log.Logger = zerolog.New(out).With().Timestamp().Logger()
	zerolog.SetGlobalLevel(zerolog.InfoLevel)
}

// quietLogging keeps what the packages log out of -check's and -release's
// output, which is lines of their own.
func quietLogging() { log.Logger = zerolog.Nop() }

func setLevel(level string) {
	lvl, err := zerolog.ParseLevel(strings.ToLower(level))
	if err != nil || level == "" {
		log.Warn().Str("level", level).Msg("unknown [log].level; staying at info")
		return
	}
	zerolog.SetGlobalLevel(lvl)
}

func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
