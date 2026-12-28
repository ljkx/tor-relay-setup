package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ljkx/tor-relay-setup/internal/host"
	"github.com/ljkx/tor-relay-setup/internal/monitor"
	"github.com/ljkx/tor-relay-setup/internal/plan"
	"github.com/ljkx/tor-relay-setup/internal/system"
)

func TestMonitorArgs(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want []string
		ok   bool
	}{
		{[]string{"monitor", "install", "--domain", "g.example.org"}, []string{"install", "--domain", "g.example.org"}, true},
		{[]string{"--dry-run", "--plain", "monitor", "status"}, []string{"status", "--dry-run"}, true},
		{[]string{"status"}, nil, false},
		{[]string{"--config", "x", "monitor"}, nil, false},
	} {
		got, ok := monitorArgs(tt.args)
		if ok != tt.ok || !slices.Equal(got, tt.want) {
			t.Errorf("monitorArgs(%q) = %q %v", tt.args, got, ok)
		}
	}
	for _, tt := range []struct {
		args []string
		want []string
		ok   bool
	}{
		{[]string{"fleet", "authorize", "--key", "k"}, []string{"--key", "k"}, true},
		{[]string{"--dry-run", "fleet", "--yes", "authorize"}, []string{"--dry-run", "--yes"}, true},
		{[]string{"fleet", "status"}, nil, false},
		{[]string{"fleet"}, nil, false},
	} {
		got, ok := fleetAuthorizeArgs(tt.args)
		if ok != tt.ok || !slices.Equal(got, tt.want) {
			t.Errorf("fleetAuthorizeArgs(%q) = %q %v", tt.args, got, ok)
		}
	}
}

func TestMonitorUsageErrors(t *testing.T) {
	for _, tt := range []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"monitor"}, 2, "needs a command"},
		{[]string{"monitor", "frobnicate"}, 2, "unknown monitor command"},
		{[]string{"monitor", "status", "--domain", "x.example.org"}, 2, "only used with monitor install"},
		{[]string{"monitor", "install", "--purge"}, 2, "--purge is only used"},
		{[]string{"monitor", "status", "--yes"}, 2, "takes no --yes"},
		{[]string{"monitor", "install", "extra"}, 2, "unexpected argument"},
		{[]string{"monitor", "install", "--local", "--domain", "g.example.org"}, 2, "--local and --domain exclude each other"},
		{[]string{"monitor", "install", "--domain", "g.example.org", "--local", "--dry-run"}, 2, "--local and --domain exclude each other"},
		{[]string{"monitor", "install", "--local", "--email", "ops@example.org"}, 2, "--email is not used with --local"},
		{[]string{"monitor", "install", "--local", "--fleet-path", "/fleet"}, 2, "--fleet-path is not used with --local"},
		{[]string{"monitor", "install", "--local", "--fleet-path", "/stats"}, 2, "only --fleet-path off is accepted"},
		{[]string{"monitor", "status", "--local"}, 2, "only used with monitor install"},
		{[]string{"monitor", "uninstall", "--local"}, 2, "only used with monitor install"},
		{[]string{"fleet", "authorize", "--remove", "--key", "x"}, 2, "--remove takes no"},
		{[]string{"fleet", "authorize", "--dry-run"}, 2, "--key is required"},
		{[]string{"fleet", "authorize", "--dry-run", "--key", "ssh-rsa AAAA x"}, 2, "ssh-ed25519"},
		{[]string{"fleet", "authorize", "--dry-run", "--key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOu1fnVr0bHb0nbiU0pWj2uy8W5H8UuK4u3Dd3s4xR9a", "--from", "relay.example.org"}, 2, "not an IP address"},
	} {
		var out, errOut bytes.Buffer
		code := run(tt.args, strings.NewReader(""), &out, &errOut)
		if code != tt.code || !strings.Contains(errOut.String(), tt.msg) {
			t.Errorf("%q: exit %d, stderr %q; want %d and %q", tt.args, code, errOut.String(), tt.code, tt.msg)
		}
	}
	var out bytes.Buffer
	if code := run([]string{"monitor", "--help"}, strings.NewReader(""), &out, &out); code != 0 || !strings.Contains(out.String(), "monitor install --domain NAME") ||
		!strings.Contains(out.String(), "monitor install --local") || !strings.Contains(out.String(), "ssh -N -L 3000:127.0.0.1:3000 USER@HOST") {
		t.Errorf("help: %d %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"--help"}, strings.NewReader(""), &out, &out); code != 0 || !strings.Contains(out.String(), "monitor install|status|uninstall") {
		t.Error("main usage does not mention monitor")
	}
}

// monitorOn makes the monitor command see a server whose files are under a
// temporary directory, with state as what monitor install recorded there.
// It has no network, so an install stops after the review.
func monitorOn(t *testing.T, state string) {
	t.Helper()
	root := t.TempDir()
	if state != "" {
		p := filepath.Join(root, monitor.StatePath)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(state), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	origHost, origFacts, origEnv := monitorHost, detectFacts, newPlanEnv
	t.Cleanup(func() { monitorHost, detectFacts, newPlanEnv = origHost, origFacts, origEnv })
	monitorHost = func() *host.Local { return &host.Local{Root: root} }
	detectFacts = func(context.Context, host.Host) (system.Facts, error) {
		return system.Facts{OSID: "debian", VersionID: "13", Codename: "trixie", PrettyName: "Debian 13", Arch: "amd64", Systemd: true}, nil
	}
	newPlanEnv = func(h host.Host, f system.Facts) *plan.Env {
		return &plan.Env{Host: h, Facts: f, HTTP: &http.Client{Transport: offline{}}, Now: time.Now}
	}
}

type offline struct{}

func (offline) RoundTrip(*http.Request) (*http.Response, error) { return nil, errors.New("offline") }

// The README's command to rotate the token names only the domain.
func TestMonitorInstallKeepsRecordedOptions(t *testing.T) {
	const state = `{"version":"v3.3.4","mode":"public","domain":"g.example.org","admin_user":"boss","inventory":"/srv/fleet.toml"}`
	for _, tt := range []struct {
		args       []string
		want, lack []string
	}{
		{[]string{"--domain", "g.example.org", "--rotate-token"},
			[]string{"inventory /srv/fleet.toml", "admin user boss", "https://g.example.org/ serves Grafana with"}, []string{"fleet UI at"}},
		{[]string{"--rotate-token"}, []string{"https://g.example.org/ serves Grafana with"}, []string{"fleet UI at"}},
		{[]string{"--fleet-path", "/fleet", "--admin-user", "chief"},
			[]string{"fleet UI at /fleet/", "admin user chief", "inventory /srv/fleet.toml"}, nil},
	} {
		monitorOn(t, state)
		var out, errOut bytes.Buffer
		run(append([]string{"monitor", "install", "--dry-run"}, tt.args...), strings.NewReader(""), &out, &errOut)
		for _, want := range tt.want {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%q: the review lacks %q:\n%s%s", tt.args, want, &out, &errOut)
			}
		}
		for _, bad := range tt.lack {
			if strings.Contains(out.String(), bad) {
				t.Errorf("%q: the review has %q:\n%s", tt.args, bad, &out)
			}
		}
	}
}

func TestMonitorUninstallNeedsARecord(t *testing.T) {
	for state, want := range map[string]struct {
		code int
		msg  string
	}{
		"":                             {1, "nothing to uninstall"},
		`{"domain":"g.exam`:            {1, "read what monitor install recorded"},
		`{"domain":"g.example.org"}`:   {0, ""},
		`{"mode":"local","domain":""}`: {0, ""},
	} {
		monitorOn(t, state)
		var out, errOut bytes.Buffer
		code := run([]string{"monitor", "uninstall", "--purge", "--dry-run"}, strings.NewReader(""), &out, &errOut)
		if code != want.code || !strings.Contains(errOut.String(), want.msg) {
			t.Errorf("state %q: exit %d, stderr %q", state, code, &errOut)
		}
		if refused := !strings.Contains(out.String(), "disable --now"); refused != (want.code != 0) {
			t.Errorf("state %q: output\n%s", state, &out)
		}
	}
}

func TestPlanRunnerNeedsConfirmation(t *testing.T) {
	var out bytes.Buffer
	p := planRunner{Title: "x", Out: &out}
	if err := p.Run(t.Context(), nil, nil); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Errorf("without a terminal: %v", err)
	}
	p.Terminal, p.In = true, strings.NewReader("n\n")
	if err := p.Run(t.Context(), nil, nil); !errors.Is(err, errDeclined) {
		t.Errorf("declined: %v", err)
	}
}
