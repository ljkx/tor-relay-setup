// Package service controls the tor systemd unit and reads its journal:
// start/stop/restart, the ORPort reachability self-test and family-key
// warnings Tor logs after a restart.
package service

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ljkx/tor-relay-setup/internal/host"
	"github.com/ljkx/tor-relay-setup/internal/relay"
)

// DefaultUnit is the Debian tor instance unit.
const DefaultUnit = "tor@default"

// defaultPoll is WaitReachable's poll interval when none is given.
const defaultPoll = 5 * time.Second

// journalTime is the --since format journalctl accepts (local time).
const journalTime = "2006-01-02 15:04:05"

// Tor manages one tor systemd unit through a host.
type Tor struct {
	Host host.Host
	Unit string // DefaultUnit when empty
}

func (t Tor) unit() string {
	if t.Unit == "" {
		return DefaultUnit
	}
	return t.Unit
}

func (t Tor) systemctl(ctx context.Context, verb string) error {
	_, err := t.Host.Run(ctx, host.Command{Name: "systemctl", Args: []string{verb, t.unit()}, Mutates: true})
	return err
}

// Active reports whether the unit is active (read-only).
func (t Tor) Active(ctx context.Context) bool {
	_, err := t.Host.Run(ctx, host.Command{Name: "systemctl", Args: []string{"is-active", "--quiet", t.unit()}})
	return err == nil
}

// settlingRe matches a unit on its way up or down. "active" is one that came
// up after Active asked.
var settlingRe = regexp.MustCompile(`(?m)^ActiveState=(activating|deactivating|active)$`)

// Settling reports whether a unit that is not Active may still be fine:
// systemd is starting or stopping it, such as during a restart, or did not
// answer in time. A unit that waits for its automatic restart has crashed,
// so it does not count (read-only).
func (t Tor) Settling(ctx context.Context) bool {
	res, err := t.Host.Run(ctx, host.Command{Name: "systemctl", Args: []string{"show", "--property=ActiveState,SubState", t.unit()}})
	if err != nil {
		return errors.Is(err, context.DeadlineExceeded)
	}
	return settlingRe.MatchString(res.Output) && !strings.Contains(res.Output, "SubState=auto-restart")
}

// Enable enables the unit at boot.
func (t Tor) Enable(ctx context.Context) error { return t.systemctl(ctx, "enable") }

// Disable disables the unit at boot.
func (t Tor) Disable(ctx context.Context) error { return t.systemctl(ctx, "disable") }

// Start starts the unit.
func (t Tor) Start(ctx context.Context) error { return t.systemctl(ctx, "start") }

// Stop stops the unit.
func (t Tor) Stop(ctx context.Context) error { return t.systemctl(ctx, "stop") }

// Restart restarts the unit.
func (t Tor) Restart(ctx context.Context) error { return t.systemctl(ctx, "restart") }

// Reload asks tor to re-read its configuration (SIGHUP via systemd).
func (t Tor) Reload(ctx context.Context) error { return t.systemctl(ctx, "reload") }

// Journal returns the unit's journal in short-iso format. since (any
// journalctl --since value), lines (-n) and priority (-p) are omitted when
// empty or non-positive.
func (t Tor) Journal(ctx context.Context, since string, lines int, priority string) (string, error) {
	args := []string{"-u", t.unit(), "--no-pager", "-o", "short-iso"}
	if since != "" {
		args = append(args, "--since", since)
	}
	if lines > 0 {
		args = append(args, "-n", strconv.Itoa(lines))
	}
	if priority != "" {
		args = append(args, "-p", priority)
	}
	res, err := t.Host.Run(ctx, host.Command{Name: "journalctl", Args: args})
	return res.Output, err
}

// Follow streams new journal lines (after the last 50) to onLine until ctx
// is cancelled; cancellation is not an error.
func (t Tor) Follow(ctx context.Context, onLine func(string)) error {
	c := host.Command{Name: "journalctl", Args: []string{"-u", t.unit(), "-f", "-n", "50", "-o", "short-iso"}}
	_, err := t.Host.Stream(ctx, c, onLine)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// settled reports whether st ends WaitReachable: IPv4 success (plus IPv6
// when wanted), or a failure notice.
func settled(st relay.SelfTest, wantIPv6 bool) bool {
	return (st.IPv4 && (st.IPv6 || !wantIPv6)) || st.Failed
}

// WaitReachable polls the journal since the given time until Tor reports
// ORPort reachability over IPv4 (and IPv6 when wantIPv6), or a failure
// notice appears; both return a nil error and the caller inspects the
// SelfTest. When ctx ends first it returns the last SelfTest and ctx.Err().
// A journalctl error is returned immediately. poll defaults to 5s.
func (t Tor) WaitReachable(ctx context.Context, since time.Time, poll time.Duration, wantIPv6 bool) (relay.SelfTest, error) {
	if poll <= 0 {
		poll = defaultPoll
	}
	sinceArg := since.Local().Format(journalTime)
	ticker := time.NewTicker(poll)
	defer ticker.Stop()

	var st relay.SelfTest
	for {
		log, err := t.Journal(ctx, sinceArg, 0, "")
		if err != nil {
			if ctx.Err() != nil {
				return st, ctx.Err()
			}
			return st, err
		}
		st = relay.ParseSelfTest(log)
		if settled(st, wantIPv6) {
			return st, nil
		}
		select {
		case <-ctx.Done():
			return st, ctx.Err()
		case <-ticker.C:
		}
	}
}

// maxFamilyWarnings caps FamilyWarnings, like the installer's `head -n 5`.
const maxFamilyWarnings = 5

// FamilyWarnings returns up to five warning-or-worse journal lines since
// the given time that mention "family" (case-insensitive), e.g. a missing or
// unreadable family key after a restart.
func (t Tor) FamilyWarnings(ctx context.Context, since time.Time) ([]string, error) {
	log, err := t.Journal(ctx, since.Local().Format(journalTime), 0, "warning")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(log, "\n") {
		if strings.Contains(strings.ToLower(line), "family") {
			out = append(out, strings.TrimSpace(line))
			if len(out) == maxFamilyWarnings {
				break
			}
		}
	}
	return out, nil
}
