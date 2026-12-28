package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ljkx/tor-relay-setup/internal/config"
	"github.com/ljkx/tor-relay-setup/internal/fleet"
	"github.com/ljkx/tor-relay-setup/internal/host"
	"github.com/ljkx/tor-relay-setup/internal/status"
)

func TestControlMasterArgs(t *testing.T) {
	fake := host.NewFake()
	f := &Fleet{Host: fake, Out: &strings.Builder{}, Multiplex: true}
	c := f.ssh("root@relay-1", "true", false)
	if len(c.Args) != 15 {
		t.Fatalf("argv = %q", c.Args)
	}
	dir := strings.TrimSuffix(strings.TrimPrefix(c.Args[3], "ControlPath="), "/%C")
	want := []string{
		"-o", "ControlMaster=auto", "-o", "ControlPath=" + dir + "/%C", "-o", "ControlPersist=120s",
		"-o", "ConnectTimeout=10",
		// A dead connection must not hang a rollout or be reused forever.
		"-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=2",
		"--", "root@relay-1",
	}
	if !slices.Equal(c.Args[:14], want) || c.Args[14] != "sh -c true" {
		t.Errorf("argv = %q\nwant %q", c.Args, want)
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("control dir %s: %v %v", dir, info, err)
	}
	// Every call shares the directory; IPv6 destinations lose their brackets.
	c2 := f.ssh("[2001:db8::1]", "true", false)
	if c2.Args[3] != c.Args[3] || c2.Args[13] != "2001:db8::1" {
		t.Errorf("second call = %q", c2.Args)
	}
	for _, a := range append(c.Args, c2.Args...) {
		if strings.Contains(a, "StrictHostKeyChecking") || strings.Contains(a, "UserKnownHostsFile") || strings.Contains(a, "BatchMode") {
			t.Errorf("host key checking must never be weakened: %q", a)
		}
	}

	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	lines := fake.CommandLines()
	wantExit := []string{
		"ssh -o ControlPath=" + dir + "/%C -O exit -- 2001:db8::1",
		"ssh -o ControlPath=" + dir + "/%C -O exit -- root@relay-1",
	}
	if !slices.Equal(lines, wantExit) {
		t.Errorf("close ran %q\nwant %q", lines, wantExit)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("control dir left behind: %v", err)
	}
	if err := f.Close(); err != nil || len(fake.Commands) != 2 {
		t.Error("a second Close should do nothing")
	}

	// Without multiplexing (tests, or no temp dir): plain ssh.
	plain := (&Fleet{Host: fake}).ssh("relay", "true", false)
	if n := len(sshOptions); !slices.Equal(plain.Args[:n], sshOptions) || plain.Args[n] != "--" {
		t.Errorf("plain argv = %q", plain.Args)
	}
}

func TestApplyUsesTheSharedConnection(t *testing.T) {
	f := newFixture(t)
	f.fleet.Multiplex = true
	if _, err := f.apply(t, Options{ConfigPath: f.config(t, baseConfig), Hosts: []string{"relay-1"}}); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	for _, c := range f.fake.Commands {
		joined := strings.Join(c.Args, " ")
		if !strings.Contains(joined, "-o ControlMaster=auto") || !strings.Contains(joined, "-o ControlPersist=120s "+strings.Join(sshOptions, " ")+" --") {
			t.Errorf("%s does not share the connection: %s", c.Name, joined)
		}
	}
	if err := f.fleet.Close(); err != nil {
		t.Fatal(err)
	}
}

// ssh binds ControlPath plus "." and 16 random characters first, so a
// directory that fits only the final name makes every host unreachable.
func TestControlSocketPathFits(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "t")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	for n := 20; n <= 60; n++ {
		tmp := filepath.Join(base, strings.Repeat("d", n-len(base)-1))
		if err := os.Mkdir(tmp, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("TMPDIR", tmp)
		f := &Fleet{Host: host.NewFake(), Multiplex: true}
		socket := f.control("relay-1") + "/" + strings.Repeat("0", 40) + "." + strings.Repeat("x", 16)
		if err := f.Close(); err != nil {
			t.Error(err)
		}
		if len(socket) >= 104 {
			t.Errorf("TMPDIR of %d characters: the socket path has %d, the limit is 103", n, len(socket))
		}
	}
}

// fleetEntry is one relay of a hand-built inventory (relay.instance is a
// key of the multi-instance relay.toml).
func fleetEntry(t *testing.T, address, instance, nick string) fleet.Entry {
	t.Helper()
	data := []byte(strings.Replace(generateConfig, "FleetRelay", nick, 1))
	s, err := config.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return fleet.Entry{Address: address, Instance: instance, Config: data, Setup: s}
}

// gate holds remote applies until the test releases them.
type gate struct {
	mu      sync.Mutex
	waiting map[string][]chan struct{}
	arrived chan string
	overlap []string // servers that ran two applies at once
}

func newGate() *gate {
	return &gate{waiting: map[string][]chan struct{}{}, arrived: make(chan string, 16)}
}

func (g *gate) hold(dest string) {
	ch := make(chan struct{})
	g.mu.Lock()
	if len(g.waiting[dest]) > 0 {
		g.overlap = append(g.overlap, dest)
	}
	g.waiting[dest] = append(g.waiting[dest], ch)
	g.mu.Unlock()
	g.arrived <- dest
	<-ch
}

func (g *gate) release(dest string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	close(g.waiting[dest][0])
	g.waiting[dest] = g.waiting[dest][1:]
}

func TestInventoryApplyFamilyFirstThenBoundedParallel(t *testing.T) {
	f := newFixture(t)
	g := newGate()
	f.fake.Handler = func(c host.Command) (host.Result, error) {
		if c.Name == "ssh" && strings.Contains(c.Args[len(c.Args)-1], "apply --config") {
			if dest := c.Args[len(c.Args)-2]; dest != "relay-1" {
				g.hold(dest)
			}
		}
		return f.sim.handle(c)
	}
	inv := fleet.Inventory{Parallel: 2, Entries: []fleet.Entry{
		fleetEntry(t, "relay-1", "default", "Fleet1"),
		fleetEntry(t, "relay-2", "default", "Fleet2"),
		fleetEntry(t, "relay-3", "default", "Fleet3"),
		fleetEntry(t, "relay-4", "default", "Fleet4"),
		fleetEntry(t, "relay-4", "second", "Fleet5"),
		fleetEntry(t, "relay-5", "default", "Fleet6"),
	}}

	type outcome struct {
		results []HostResult
		err     error
	}
	done := make(chan outcome)
	go func() {
		results, err := f.fleet.Apply(context.Background(), Options{Inventory: &inv})
		done <- outcome{results, err}
	}()

	// Drive the gated applies: two may run at once, never three, and the
	// two relays of relay-4 never overlap.
	var held []string
	got := 0
	for got < 5 || len(held) > 0 {
		if len(held) < 2 && got < 5 {
			select {
			case d := <-g.arrived:
				held, got = append(held, d), got+1
				continue
			case <-time.After(5 * time.Second):
				t.Fatalf("only %v are applying; parallel = 2 should run two servers at once", held)
			}
		}
		select {
		case d := <-g.arrived:
			t.Fatalf("%s started while %v were applying (parallel = 2)", d, held)
		case <-time.After(30 * time.Millisecond):
		}
		g.release(held[0])
		held = held[1:]
	}
	res := <-done
	if res.err != nil {
		t.Fatalf("Apply: %v\n%s", res.err, f.out)
	}
	if outcomes(res.results) != "relay-1=ok relay-2=ok relay-3=ok relay-4=ok relay-4=ok relay-5=ok" {
		t.Errorf("outcomes = %s", outcomes(res.results))
	}

	// The family host was applied and its key fetched before any other
	// host was even probed.
	calls := strings.Join(f.sim.calls, "|")
	if !strings.HasPrefix(calls, "relay-1 probe|relay-1 scp|relay-1 apply|relay-1 fetch|") {
		t.Errorf("calls = %s", calls)
	}
	// Every further relay imports the fetched key under its own nickname.
	for i, e := range inv.Entries[1:] {
		up := f.sim.uploads[e.Address]
		s, err := config.Parse(up["relay.toml"])
		if err != nil {
			t.Fatal(err)
		}
		if s.Family.Mode != "import" || s.Family.FamilyID != testID {
			t.Errorf("%s: family %+v", e.Address, s.Family)
		}
		if e.Address != "relay-4" && s.Relay.Nickname != fmt.Sprintf("Fleet%d", i+2) {
			t.Errorf("%s: nickname %s", e.Address, s.Relay.Nickname)
		}
	}
	out := f.out.String()
	for _, want := range []string{
		"==> [5/6] relay-4/Fleet5",
		"[relay-4/Fleet4] Relay configured.",
		"[relay-1] fetched FamilyId " + testID + "; the other relays join this family",
		"  relay-4  Fleet5 (second)  ok",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestInventoryApplyStopsWithoutKeepGoing(t *testing.T) {
	f := newFixture(t)
	f.sim.failApply["relay-2"] = true
	inv := fleet.Inventory{Parallel: 1, Entries: []fleet.Entry{
		fleetEntry(t, "relay-1", "default", "Fleet1"),
		fleetEntry(t, "relay-2", "default", "Fleet2"),
		fleetEntry(t, "relay-3", "default", "Fleet3"),
	}}
	results, err := f.fleet.Apply(context.Background(), Options{Inventory: &inv})
	if err == nil || outcomes(results) != "relay-1=ok relay-2=failed relay-3=skipped" {
		t.Fatalf("err %v, outcomes %s", err, outcomes(results))
	}
	// --parallel overrides the inventory and --keep-going continues.
	f2 := newFixture(t)
	f2.sim.failApply["relay-2"] = true
	results, _ = f2.fleet.Apply(context.Background(), Options{Inventory: &inv, KeepGoing: true, Parallel: 3})
	if outcomes(results) != "relay-1=ok relay-2=failed relay-3=ok" {
		t.Errorf("keep going: %s", outcomes(results))
	}
}

// family is the family table of the config last uploaded to dest.
func (s *sim) family(t *testing.T, dest string) config.Family {
	t.Helper()
	setup, err := config.Parse(s.uploads[dest]["relay.toml"])
	if err != nil {
		t.Fatalf("%s: %v", dest, err)
	}
	return setup.Family
}

func familyFleet(t *testing.T, names ...string) fleet.Inventory {
	t.Helper()
	inv := fleet.Inventory{Parallel: 1, Entries: []fleet.Entry{
		fleetEntry(t, "relay-1", "default", "Fleet1"),
		fleetEntry(t, "relay-2", "default", "Fleet2"),
		fleetEntry(t, "relay-3", "default", "Fleet3"),
	}}
	inv, err := inv.Only(names)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

// Applying part of a fleet must never start a second family: the key comes
// from the inventory's family host, also when --only leaves that out.
func TestOnlyJoinsTheFleetsFamily(t *testing.T) {
	f := newFixture(t)
	f.sim.install("relay-1", testKeyPath)
	inv := familyFleet(t, "relay-3")
	if _, err := f.fleet.Apply(context.Background(), Options{Inventory: &inv}); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if got := f.sim.family(t, "relay-3"); got.Mode != "import" || got.FamilyID != testID {
		t.Errorf("relay-3 got family %+v, want an import of %s", got, testID)
	}
	if !bytes.Equal(f.sim.uploads["relay-3"]["fleet.secret_family_key"], testKey) {
		t.Error("relay-3 did not get the family key")
	}
	if got, want := strings.Join(f.sim.calls, "|"), "relay-1 lookup|relay-1 fetch|relay-3 probe|relay-3 scp|relay-3 apply"; got != want {
		t.Errorf("calls:\n%s\nwant:\n%s", got, want)
	}
	if out := f.out.String(); !strings.Contains(out, "the family key comes from relay-1") || strings.Contains(out, "TRS-") || strings.Contains(out, base64.StdEncoding.EncodeToString(testKey)[:20]) {
		t.Errorf("output:\n%s", out)
	}

	// A dry run looks the key up too, but never reads it.
	f.sim.calls = nil
	if _, err := f.fleet.Apply(context.Background(), Options{Inventory: &inv, DryRun: true}); err != nil {
		t.Fatalf("dry run: %v\n%s", err, f.out)
	}
	if got, want := strings.Join(f.sim.calls, "|"), "relay-1 lookup|relay-3 probe|relay-3 scp|relay-3 apply"; got != want {
		t.Errorf("dry run calls:\n%s\nwant:\n%s", got, want)
	}
}

func TestOnlyRefusesWithoutTheFamilyKey(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*fixture)
		want  string
	}{
		{"no key yet", func(*fixture) {}, "relay-1, which --only leaves out and which has no family key yet; apply it first"},
		{"no sudo", func(f *fixture) { f.sim.user["relay-1"], f.sim.noSudo["relay-1"] = true, true }, "could not be looked up: the remote user is not root and sudo asks for a password"},
		{"unreachable", func(f *fixture) {
			f.fake.Handler = func(host.Command) (host.Result, error) {
				return host.Result{ExitCode: 255, Output: "ssh: connect to host relay-1 port 22: No route to host\n"}, &host.ExitError{ExitCode: 255}
			}
		}, "could not be looked up: ssh failed: ssh could not connect"},
	}
	for _, tt := range tests {
		for _, dryRun := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, dry run %v", tt.name, dryRun), func(t *testing.T) {
				f := newFixture(t)
				tt.setup(f)
				inv := familyFleet(t, "relay-2", "relay-3")
				_, err := f.fleet.Apply(context.Background(), Options{Inventory: &inv, KeepGoing: true, DryRun: dryRun})
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Errorf("err = %v, want %q", err, tt.want)
				}
				if len(f.fake.Commands) != 1 || len(f.sim.uploads) != 0 {
					t.Errorf("went on after the lookup: %q", f.fake.CommandLines())
				}
			})
		}
	}
}

// "generate" refuses an existing key, so a second run (a changed setting, a
// new relay, a retry) has to import it, on the family host as well.
func TestApplyAgainKeepsTheFamily(t *testing.T) {
	f := newFixture(t)
	f.sim.failApply["relay-3"] = true
	inv := familyFleet(t)
	if results, _ := f.fleet.Apply(context.Background(), Options{Inventory: &inv}); outcomes(results) != "relay-1=ok relay-2=ok relay-3=failed" {
		t.Fatalf("first run: %s\n%s", outcomes(results), f.out)
	}
	delete(f.sim.failApply, "relay-3")

	own := config.Family{Mode: "import", KeyName: "fleet", ImportKey: testKeyPath}
	same := func(a, b config.Family) bool {
		return a.Mode == b.Mode && a.ImportKey == b.ImportKey && a.FamilyID == b.FamilyID
	}
	// The dry run first: relay-1 and relay-2 have the key, relay-3 does not.
	f.sim.calls = nil
	if _, err := f.fleet.Apply(context.Background(), Options{Inventory: &inv, DryRun: true}); err != nil {
		t.Fatalf("dry run: %v\n%s", err, f.out)
	}
	if strings.Contains(strings.Join(f.sim.calls, "|"), "fetch") {
		t.Errorf("a dry run fetched the family key: %q", f.sim.calls)
	}
	if !same(f.sim.family(t, "relay-1"), own) || !same(f.sim.family(t, "relay-2"), own) || f.sim.family(t, "relay-3").Mode != "generate" {
		t.Errorf("dry run families: %+v, %+v, %+v", f.sim.family(t, "relay-1"), f.sim.family(t, "relay-2"), f.sim.family(t, "relay-3"))
	}
	for _, want := range []string{
		"[relay-1] the family key fleet.secret_family_key is already installed; keeping it",
		"[relay-1] dry run: would fetch the installed family key",
		"[relay-2] the family key fleet.secret_family_key is already installed; the real run checks that it is the one from relay-1",
	} {
		if !strings.Contains(f.out.String(), want) {
			t.Errorf("dry run output lacks %q:\n%s", want, f.out)
		}
	}

	results, err := f.fleet.Apply(context.Background(), Options{Inventory: &inv})
	if err != nil {
		t.Fatalf("second run: %v, %s\n%s", err, outcomes(results), f.out)
	}
	// The family host keeps its key where it is; nothing secret is uploaded.
	if !same(f.sim.family(t, "relay-1"), own) || len(f.sim.uploads["relay-1"]) != 2 {
		t.Errorf("relay-1: family %+v, files %q", f.sim.family(t, "relay-1"), keys(f.sim.uploads["relay-1"]))
	}
	for _, h := range []string{"relay-2", "relay-3"} {
		if got := f.sim.family(t, h); got.Mode != "import" || got.FamilyID != testID || got.ImportKey != tmpFor(h)+"/fleet.secret_family_key" {
			t.Errorf("%s: family %+v", h, got)
		}
	}

	// The same for the family host alone.
	inv = familyFleet(t, "relay-1")
	if _, err := f.fleet.Apply(context.Background(), Options{Inventory: &inv}); err != nil {
		t.Errorf("the family host alone: %v\n%s", err, f.out)
	}
}

// probeJSON is a fleet-probe answer for one relay.
func probeJSON(t *testing.T, active bool) string {
	t.Helper()
	var r status.Report
	r.Relay.Configured, r.Relay.Nickname, r.Relay.ORPort = true, "Fleet", 9001
	r.Service.Unit, r.Service.Active = "tor@default", active
	r.Listener.IPv4 = active
	data, err := json.Marshal(fleet.Probe{Version: "v3.2.0", Relays: []fleet.RelayProbe{{Report: r}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestProbeClassifies(t *testing.T) {
	good := probeJSON(t, true)
	tests := []struct {
		name   string
		out    string
		code   int
		state  fleet.HostState
		detail string
	}{
		{"ok", "sudo: unable to resolve host x\n" + good + "\n", 0, fleet.HostOK, ""},
		{"unreachable", "ssh: connect to host relay-1 port 22: Connection refused\n", 255, fleet.HostUnreachable, "ssh: connect to host relay-1 port 22: Connection refused"},
		{"too old", "unknown command \"fleet-probe\"\n\ntor-relay-setup — set up\n", 2, fleet.HostTooOld, "run self-update"},
		{"not installed", "TRS-NOBINARY\n", 127, fleet.HostMissing, "not installed"},
		{"garbage", "hello\n", 0, fleet.HostFailed, "no probe document"},
		{"crash", "panic: boom\n", 1, fleet.HostFailed, "panic: boom"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := host.NewFake()
			fake.Handler = func(c host.Command) (host.Result, error) {
				res := host.Result{Output: tt.out, ExitCode: tt.code}
				if tt.code != 0 {
					return res, &host.ExitError{ExitCode: tt.code, Output: tt.out}
				}
				return res, nil
			}
			f := &Fleet{Host: fake, Out: &strings.Builder{}}
			hp := f.Probe(context.Background(), "root@relay-1")
			if hp.State != tt.state || !strings.Contains(hp.Detail, tt.detail) || hp.Address != "root@relay-1" || hp.At.IsZero() {
				t.Errorf("probe = %+v", hp)
			}
			if tt.state == fleet.HostOK && (hp.Probe.Version != "v3.2.0" || !hp.Probe.Relays[0].Report.Service.Active) {
				t.Errorf("document = %+v", hp.Probe)
			}
			c := fake.Commands[0]
			if c.Mutates || !strings.Contains(c.Args[len(c.Args)-1], `exec $s "$b" fleet-probe`) {
				t.Errorf("command = %s", c)
			}
		})
	}
}

// TestTimeoutIsUnreachable kills a real process, as a host that accepts the
// connection and never answers does.
func TestTimeoutIsUnreachable(t *testing.T) {
	needSh(t)
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	hp := (&Fleet{Host: host.NewLocal(), Out: &strings.Builder{}}).Probe(ctx, "relay-1")
	if hp.State != fleet.HostUnreachable || hp.Detail != "timed out" {
		t.Errorf("state %s, detail %q; want unreachable, timed out", hp.State, hp.Detail)
	}
}

// Ctrl-C is no failure of the relays that were not reached.
func TestInterruptedRunsSayWhy(t *testing.T) {
	interrupted := func(cancel func(), next func(host.Command) (host.Result, error), at string) func(host.Command) (host.Result, error) {
		return func(c host.Command) (host.Result, error) {
			if strings.Contains(c.String(), at) {
				cancel()
				return host.Result{}, fmt.Errorf("ssh: %w", context.Canceled) // as host.Local reports it
			}
			return next(c)
		}
	}
	check := func(name string, results []HostResult, err error) {
		t.Helper()
		if err == nil || outcomes(results) != "relay-1=failed relay-2=skipped relay-3=skipped" {
			t.Fatalf("%s: err %v, outcomes %s", name, err, outcomes(results))
		}
		if msg := results[0].Err.Error(); !strings.Contains(msg, "context canceled") || strings.Contains(msg, "exit status") {
			t.Errorf("%s: relay-1: %v", name, results[0].Err)
		}
		if !errors.Is(results[2].Err, context.Canceled) {
			t.Errorf("%s: relay-3 skipped because %q", name, results[2].Err)
		}
	}

	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	f.fake.Handler = interrupted(cancel, f.sim.handle, "apply --config")
	results, err := f.fleet.Apply(ctx, Options{ConfigPath: f.config(t, baseConfig), Hosts: []string{"relay-1", "relay-2", "relay-3"}})
	check("apply", results, err)

	_, fl, _, entries := newRollout(t)
	ctx, cancel = context.WithCancel(context.Background())
	fake := fl.Host.(*host.Fake)
	fake.Handler = interrupted(cancel, fake.Handler, "tor restart")
	results, err = fl.Rollout(ctx, RolloutOptions{Action: Restart, Entries: entries})
	check("rollout", results, err)
}

func TestProbeAllIsBoundedAndOrdered(t *testing.T) {
	var mu sync.Mutex
	inflight, peak := 0, 0
	fake := host.NewFake()
	good := probeJSON(t, true)
	fake.Handler = func(c host.Command) (host.Result, error) {
		mu.Lock()
		inflight++
		peak = max(peak, inflight)
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		mu.Lock()
		inflight--
		mu.Unlock()
		return host.Result{Output: good}, nil
	}
	f := &Fleet{Host: fake, Out: &strings.Builder{}}
	addrs := []string{"a", "b", "c", "d", "e", "f", "g"}
	got := f.ProbeAll(context.Background(), addrs, 3)
	for i, hp := range got {
		if hp.Address != addrs[i] || hp.State != fleet.HostOK {
			t.Errorf("probe %d = %+v", i, hp)
		}
	}
	if peak > 3 {
		t.Errorf("%d probes ran at once, limit 3", peak)
	}
}

// TestInstalledScriptRuns runs the remote wrapper locally against a stub.
func TestInstalledScriptRuns(t *testing.T) {
	needSh(t)
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "tor-relay-setup"), []byte("#!/bin/sh\nprintf '%s|' \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	shPath, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	env := []string{"PATH=" + bin + ":" + filepath.Dir(shPath) + ":/usr/bin:/bin"}
	out, err := exec.Command("env", append(env, "sh", "-c", installedScript("tor restart --yes --plain", false))...).CombinedOutput()
	if err != nil || !strings.HasSuffix(string(out), "tor|restart|--yes|--plain|") {
		t.Errorf("output %q, %v", out, err)
	}
	// Without the tool on PATH (or in /usr/local/bin) it says so.
	if _, err := os.Stat("/usr/local/bin/tor-relay-setup"); err == nil {
		t.Skip("tor-relay-setup is installed on this machine")
	}
	empty := t.TempDir()
	cmd := exec.Command("env", "PATH="+empty+":"+filepath.Dir(shPath), "sh", "-c", installedScript("fleet-probe", false))
	out, err = cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 127 || !strings.Contains(string(out), "TRS-NOBINARY") {
		t.Errorf("missing tool: %q, %v", out, err)
	}
}

// rolloutSim answers `tor VERB` and fleet-probe calls for a rollout.
type rolloutSim struct {
	mu        sync.Mutex
	calls     []string
	failVerb  map[string]int    // host → exit code of tor VERB
	output    map[string]string // host → output of a failing tor VERB
	unhealthy map[string]int    // host → number of probes that show tor stopped (-1: forever)
}

func (s *rolloutSim) handle(t *testing.T) func(host.Command) (host.Result, error) {
	return func(c host.Command) (host.Result, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		dest, script := c.Args[len(c.Args)-2], c.Args[len(c.Args)-1]
		if strings.Contains(script, "fleet-probe") {
			s.calls = append(s.calls, dest+" probe")
			healthy := true
			if n := s.unhealthy[dest]; n != 0 {
				healthy = false
				if n > 0 {
					s.unhealthy[dest] = n - 1
				}
			}
			return host.Result{Output: probeJSON(t, healthy)}, nil
		}
		_, args, _ := strings.Cut(script, `exec $s "$b" `)
		s.calls = append(s.calls, dest+" "+strings.TrimSuffix(args, "'"))
		if code := s.failVerb[dest]; code != 0 {
			return host.Result{ExitCode: code, Output: s.output[dest]}, &host.ExitError{ExitCode: code}
		}
		return host.Result{Output: "  systemctl restart tor@default\nTor restarted.\n"}, nil
	}
}

func newRollout(t *testing.T) (*rolloutSim, *Fleet, *strings.Builder, []fleet.Entry) {
	t.Helper()
	sim := &rolloutSim{failVerb: map[string]int{}, output: map[string]string{}, unhealthy: map[string]int{}}
	fake := host.NewFake()
	fake.Handler = sim.handle(t)
	out := &strings.Builder{}
	entries := []fleet.Entry{
		fleetEntry(t, "relay-1", "default", "One"),
		fleetEntry(t, "relay-2", "default", "Two"),
		fleetEntry(t, "relay-3", "default", "Three"),
	}
	return sim, &Fleet{Host: fake, Out: out}, out, entries
}

func TestRolloutOneAtATimeWaitingForHealth(t *testing.T) {
	sim, f, out, entries := newRollout(t)
	sim.unhealthy["relay-2"] = 2 // comes back on the third probe
	results, err := f.Rollout(context.Background(), RolloutOptions{Action: Restart, Entries: entries, Poll: time.Millisecond, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if outcomes(results) != "relay-1=ok relay-2=ok relay-3=ok" {
		t.Errorf("outcomes = %s", outcomes(results))
	}
	want := "relay-1 tor restart --yes --plain|relay-1 probe|" +
		"relay-2 tor restart --yes --plain|relay-2 probe|relay-2 probe|relay-2 probe|" +
		"relay-3 tor restart --yes --plain|relay-3 probe"
	if got := strings.Join(sim.calls, "|"); got != want {
		t.Errorf("calls:\n%s\nwant\n%s", got, want)
	}
	cmd := f.Host.(*host.Fake).Commands[0]
	if !cmd.Mutates || !strings.Contains(cmd.Args[len(cmd.Args)-1], "TRS-NOSUDO") {
		t.Errorf("a real rollout needs root on the host: %s", cmd)
	}
	for _, w := range []string{"==> [2/3] restart relay-2", "[relay-2] Tor restarted.", "[relay-2] running and listening", "  relay-3  Three  ok"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
}

func TestRolloutStopsOnFailure(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(*rolloutSim)
		keepGoing bool
		outcomes  string
		reason    string
	}{
		{"never healthy", func(s *rolloutSim) { s.unhealthy["relay-2"] = -1 }, false,
			"relay-1=ok relay-2=failed relay-3=skipped", "not running and listening after 30ms (tor@default is not active)"},
		{"command fails", func(s *rolloutSim) {
			s.failVerb["relay-2"], s.output["relay-2"] = 1, "error: tor@default did not come back\n"
		}, false,
			"relay-1=ok relay-2=failed relay-3=skipped", "tor restart failed: error: tor@default did not come back"},
		{"too old", func(s *rolloutSim) { s.failVerb["relay-2"], s.output["relay-2"] = 2, "unknown command \"tor\"\n" }, false,
			"relay-1=ok relay-2=failed relay-3=skipped", "too old on this host for `tor restart` — run self-update"},
		{"no sudo", func(s *rolloutSim) { s.failVerb["relay-2"], s.output["relay-2"] = 126, "TRS-NOSUDO\n" }, false,
			"relay-1=ok relay-2=failed relay-3=skipped", "sudo asks for a password"},
		{"unreachable", func(s *rolloutSim) {
			s.failVerb["relay-2"], s.output["relay-2"] = 255, "ssh: Could not resolve hostname relay-2\n"
		}, true,
			"relay-1=ok relay-2=failed relay-3=ok", "ssh could not connect or authenticate (ssh: Could not resolve hostname relay-2)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sim, f, out, entries := newRollout(t)
			tt.setup(sim)
			results, err := f.Rollout(context.Background(), RolloutOptions{Action: Restart, Entries: entries, KeepGoing: tt.keepGoing, Poll: time.Millisecond, Timeout: 30 * time.Millisecond})
			if err == nil || outcomes(results) != tt.outcomes {
				t.Fatalf("err %v, outcomes %s\n%s", err, outcomes(results), out)
			}
			if !strings.Contains(results[1].Err.Error(), tt.reason) {
				t.Errorf("reason = %v, want %q", results[1].Err, tt.reason)
			}
			if !tt.keepGoing {
				if !strings.Contains(results[2].Err.Error(), "rollout stopped after an earlier failure") || strings.Contains(strings.Join(sim.calls, "|"), "relay-3") {
					t.Errorf("relay-3 was touched: %v %q", results[2].Err, sim.calls)
				}
			}
		})
	}
}

func TestRolloutDryRunAndVerbs(t *testing.T) {
	sim, f, _, entries := newRollout(t)
	entries[2].Instance = "second"
	if _, err := f.Rollout(context.Background(), RolloutOptions{Action: UpdateTor, Entries: entries, DryRun: true}); err != nil {
		t.Fatal(err)
	}
	want := "relay-1 tor update --yes --plain --dry-run|relay-2 tor update --yes --plain --dry-run|relay-3 tor update --yes --plain --instance second --dry-run"
	if got := strings.Join(sim.calls, "|"); got != want {
		t.Errorf("calls:\n%s\nwant\n%s", got, want)
	}
	for _, c := range f.Host.(*host.Fake).Commands {
		if c.Mutates || strings.Contains(c.Args[len(c.Args)-1], "TRS-NOSUDO") {
			t.Errorf("a dry run should not mutate or require sudo: %s", c)
		}
	}
	if _, err := f.Rollout(context.Background(), RolloutOptions{Action: Reload}); err == nil {
		t.Error("no entries accepted")
	}
	for in, want := range map[string]Action{"restart": Restart, "reload": Reload, "update-tor": UpdateTor} {
		if got, ok := ParseAction(in); !ok || got != want {
			t.Errorf("ParseAction(%q) = %q", in, got)
		}
	}
	if _, ok := ParseAction("status"); ok {
		t.Error("status is no rolling action")
	}
}

func TestFamilyKeyComesFromTheInstanceKeyDirectory(t *testing.T) {
	f := newFixture(t)
	inv := fleet.Inventory{Parallel: 1, Entries: []fleet.Entry{
		fleetEntry(t, "relay-1", "second", "Fleet1"),
		fleetEntry(t, "relay-2", "default", "Fleet2"),
	}}
	if _, err := f.fleet.Apply(context.Background(), Options{Inventory: &inv}); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if !f.fake.Ran("TRS-KEY-BEGIN", "/var/lib/tor-instances/second/keys/fleet.secret_family_key") {
		t.Errorf("the key was not fetched from the instance directory:\n%s", strings.Join(f.fake.CommandLines(), "\n"))
	}
	for in, want := range map[string]string{"": "/var/lib/tor/keys", "default": "/var/lib/tor/keys", "second": "/var/lib/tor-instances/second/keys"} {
		if got, err := keyDirFor(in); err != nil || got != want {
			t.Errorf("keyDirFor(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"../etc", "a b", "x/y"} {
		if _, err := keyDirFor(bad); err == nil {
			t.Errorf("keyDirFor(%q) accepted", bad)
		}
	}
}
