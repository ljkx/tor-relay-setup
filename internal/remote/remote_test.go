package remote

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ljkx/tor-relay-setup/internal/config"
	"github.com/ljkx/tor-relay-setup/internal/family"
	"github.com/ljkx/tor-relay-setup/internal/host"
	"github.com/ljkx/tor-relay-setup/internal/plan"
)

var (
	testID  = family.IDFromSecret(testKey)
	testKey = func() []byte {
		k := make([]byte, 96)
		copy(k, family.KeyHeader)
		for i := len(family.KeyHeader); i < len(k); i++ {
			k[i] = byte(i)
		}
		return k
	}()
)

const baseConfig = `[relay]
nickname = "FleetRelay"
contact = "ops@example.org"

[bandwidth]
monthly_quota = "10TB"
`

const generateConfig = baseConfig + `
[family]
mode = "generate"
key_name = "fleet"
`

// sim plays a set of remote hosts behind ssh and scp.
type sim struct {
	mu        sync.Mutex
	arch      map[string]string // uname -m, default x86_64
	user      map[string]bool   // non-root hosts
	noSudo    map[string]bool
	failApply map[string]bool
	badKey    bool
	keys      map[string]map[string]bool   // host → installed family key files
	uploads   map[string]map[string][]byte // host → file name → content
	calls     []string                     // "host kind"
}

func newSim() *sim {
	return &sim{arch: map[string]string{}, user: map[string]bool{}, noSudo: map[string]bool{}, failApply: map[string]bool{}, keys: map[string]map[string]bool{}, uploads: map[string]map[string][]byte{}}
}

const testKeyPath = "/var/lib/tor/keys/fleet.secret_family_key"

func (s *sim) install(dest, keyPath string) {
	if s.keys[dest] == nil {
		s.keys[dest] = map[string]bool{}
	}
	s.keys[dest][keyPath] = true
}

// lookup answers familyKeyScript.
func (s *sim) lookup(dest, script string) string {
	if s.noSudo[dest] {
		return ""
	}
	for p := range s.keys[dest] {
		if strings.Contains(script, "test -e "+p+";") {
			return "TRS-FAMILY-KEY yes\n"
		}
	}
	return "TRS-FAMILY-KEY no\n"
}

// applyFamily does what the uploaded config's family settings do in a real
// apply: the preflight check, then the key is installed.
func (s *sim) applyFamily(dest string, dryRun bool) error {
	setup, err := config.Parse(s.uploads[dest]["relay.toml"])
	if err != nil {
		return err
	}
	h := host.NewFake()
	for p := range s.keys[dest] {
		if !s.noSudo[dest] {
			h.Files[p] = testKey
		}
	}
	if err := plan.CheckFamily(h, setup); err != nil {
		return err
	}
	name := setup.Family.KeyName + secretSuffix
	switch setup.Family.Mode {
	case "generate":
	case "import":
		name = path.Base(setup.Family.ImportKey)
		if s.uploads[dest][name] == nil && !s.keys[dest][setup.Family.ImportKey] {
			return fmt.Errorf("open %s: no such file or directory", setup.Family.ImportKey)
		}
	default:
		return nil
	}
	if !dryRun {
		s.install(dest, path.Join(setup.Instance().KeyDir, name))
	}
	return nil
}

func tmpFor(dest string) string { return "/tmp/tor-relay-setup." + strings.ReplaceAll(dest, "@", "_") }

func (s *sim) handle(c host.Command) (host.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func(code int, out string) (host.Result, error) {
		return host.Result{Output: out, ExitCode: code}, &host.ExitError{Command: c.String(), ExitCode: code, Output: out}
	}
	switch c.Name {
	case "scp":
		target := c.Args[len(c.Args)-1]
		dest, _, _ := strings.Cut(target, ":")
		s.calls = append(s.calls, dest+" scp")
		s.uploads[dest] = map[string][]byte{}
		start := 0
		for i, a := range c.Args {
			if a == "--" {
				start = i + 1
				break
			}
		}
		for _, src := range c.Args[start : len(c.Args)-1] {
			data, err := os.ReadFile(src)
			if err != nil {
				return fail(1, err.Error())
			}
			s.uploads[dest][filepath.Base(src)] = data
		}
		return host.Result{}, nil
	case "ssh":
		dest, script := c.Args[len(c.Args)-2], c.Args[len(c.Args)-1]
		switch {
		case strings.Contains(script, "TRS-ARCH"):
			s.calls = append(s.calls, dest+" probe")
			arch := s.arch[dest]
			if arch == "" {
				arch = "x86_64"
			}
			out := "Warning: Permanently added '" + dest + "' to the list of known hosts.\nTRS-ARCH " + arch + "\n"
			if s.user[dest] {
				sudo := "yes"
				if s.noSudo[dest] {
					sudo = "no"
				}
				out += "TRS-UID 1000\nTRS-SUDO " + sudo + "\n"
			} else {
				out += "TRS-UID 0\n"
			}
			out += "TRS-TMP " + tmpFor(dest) + "\n"
			if strings.Contains(script, "TRS-FAMILY-KEY") {
				out += s.lookup(dest, script)
			}
			return host.Result{Output: out}, nil
		case strings.Contains(script, "TRS-FAMILY-KEY"):
			s.calls = append(s.calls, dest+" lookup")
			return host.Result{Output: s.lookup(dest, script)}, nil
		case strings.Contains(script, "apply --config"):
			s.calls = append(s.calls, dest+" apply")
			if s.failApply[dest] {
				return fail(1, "[1/9] Checking the system\n      FAILED: boom\n")
			}
			if err := s.applyFamily(dest, strings.Contains(script, "--dry-run")); err != nil {
				return fail(1, "[1/9] Checking the system\n      FAILED: "+err.Error()+"\n")
			}
			return host.Result{Output: "[1/9] Checking the system\nRelay configured.\n"}, nil
		case strings.Contains(script, "TRS-KEY-BEGIN"):
			s.calls = append(s.calls, dest+" fetch")
			key := base64.StdEncoding.EncodeToString(testKey)
			if s.badKey {
				key = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("not a key "), 10))
			}
			return host.Result{Output: "TRS-KEY-BEGIN\n" + key[:40] + "\n" + key[40:] + "\nTRS-KEY-END\n"}, nil
		case strings.HasPrefix(script, "sh -c 'rm -rf -- "):
			s.calls = append(s.calls, dest+" cleanup")
			return host.Result{}, nil
		}
	}
	return fail(127, "unexpected command "+c.String())
}

type fixture struct {
	sim   *sim
	fake  *host.Fake
	fleet *Fleet
	out   *bytes.Buffer
	exe   string
	dir   string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	exe := filepath.Join(dir, "tor-relay-setup-local-build")
	if err := os.WriteFile(exe, []byte("BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	f := &fixture{sim: newSim(), fake: host.NewFake(), out: &bytes.Buffer{}, exe: exe, dir: dir}
	f.fake.Handler = f.sim.handle
	f.fleet = &Fleet{Host: f.fake, Out: f.out, Executable: func() (string, error) { return exe, nil }, GOOS: "linux", GOARCH: "amd64"}
	return f
}

func (f *fixture) config(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(f.dir, "relay.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (f *fixture) apply(t *testing.T, opt Options) ([]HostResult, error) {
	t.Helper()
	return f.fleet.Apply(context.Background(), opt)
}

func outcomes(results []HostResult) string {
	parts := make([]string, len(results))
	for i, r := range results {
		parts[i] = r.Host + "=" + string(r.Outcome)
	}
	return strings.Join(parts, " ")
}

func TestFleetGenerateSharesTheFamily(t *testing.T) {
	f := newFixture(t)
	f.sim.user["admin@relay-2"] = true
	cfg := f.config(t, generateConfig)
	hosts := []string{"root@relay-1", "admin@relay-2", "relay-3"}
	results, err := f.apply(t, Options{ConfigPath: cfg, Hosts: hosts})
	if err != nil {
		t.Fatalf("Apply: %v\n%s", err, f.out)
	}
	if got := outcomes(results); got != "root@relay-1=ok admin@relay-2=ok relay-3=ok" {
		t.Errorf("outcomes = %s", got)
	}
	wantCalls := "root@relay-1 probe|root@relay-1 scp|root@relay-1 apply|root@relay-1 fetch|" +
		"admin@relay-2 probe|admin@relay-2 scp|admin@relay-2 apply|relay-3 probe|relay-3 scp|relay-3 apply"
	if got := strings.Join(f.sim.calls, "|"); got != wantCalls {
		t.Errorf("calls:\n%s\nwant:\n%s", got, wantCalls)
	}

	// Host 1 gets the config byte for byte and no key.
	up1 := f.sim.uploads["root@relay-1"]
	if string(up1["relay.toml"]) != generateConfig || string(up1["tor-relay-setup"]) != "BINARY" || len(up1) != 2 {
		t.Errorf("host 1 uploads: %q", keys(up1))
	}
	// Further hosts import the key fetched from host 1.
	for _, h := range hosts[1:] {
		up := f.sim.uploads[h]
		if !bytes.Equal(up["fleet.secret_family_key"], testKey) || string(up["fleet.public_family_id"]) != testID+"\n" {
			t.Errorf("%s: key files not uploaded: %q", h, keys(up))
		}
		s, err := config.Parse(up["relay.toml"])
		if err != nil {
			t.Fatalf("%s: derived config does not parse: %v\n%s", h, err, up["relay.toml"])
		}
		if s.Family.Mode != "import" || s.Family.ImportKey != tmpFor(h)+"/fleet.secret_family_key" || s.Family.FamilyID != testID {
			t.Errorf("%s: derived family = %+v", h, s.Family)
		}
		if s.Relay.Nickname != "FleetRelay" || s.Bandwidth.MonthlyQuota != "10TB" {
			t.Errorf("%s: derived config lost settings: %+v", h, s)
		}
		if err := s.Validate(); err != nil {
			t.Errorf("%s: derived config is invalid: %v", h, err)
		}
	}

	// argv: separate entries, ConnectTimeout, no host key overrides.
	for _, c := range f.fake.Commands {
		joined := strings.Join(c.Args, " ")
		if !strings.Contains(joined, strings.Join(sshOptions, " ")+" --") || strings.Contains(joined, "StrictHostKeyChecking") || strings.Contains(joined, "BatchMode") {
			t.Errorf("unexpected options: %s", c.String())
		}
	}
	probe := f.fake.Commands[0]
	if probe.Name != "ssh" || probe.Args[len(probe.Args)-2] != "root@relay-1" || !strings.HasPrefix(script(probe), "sh -c '") {
		t.Errorf("probe argv = %q", probe.Args)
	}
	scp := f.fake.Commands[1]
	if scp.Name != "scp" || scp.Args[0] != "-q" || scp.Args[len(scp.Args)-1] != "root@relay-1:"+tmpFor("root@relay-1")+"/" {
		t.Errorf("scp argv = %q", scp.Args)
	}
	apply1, apply2 := script(f.fake.Commands[2]), script(f.fake.Commands[6])
	if strings.Contains(apply1, "sudo") || !strings.Contains(apply1, `apply --config "$tmp/relay.toml" --yes --plain`) || strings.Contains(apply1, "--dry-run") {
		t.Errorf("root host apply = %s", apply1)
	}
	if !strings.Contains(apply2, `sudo -n "$tmp/tor-relay-setup" apply`) {
		t.Errorf("sudo host apply = %s", apply2)
	}

	out := f.out.String()
	for _, want := range []string{
		"==> [1/3] root@relay-1",
		"[root@relay-1] Warning: Permanently added",
		"[admin@relay-2] Relay configured.",
		"[root@relay-1] fetched FamilyId " + testID,
		"Summary:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "TRS-") || strings.Contains(out, base64.StdEncoding.EncodeToString(testKey)[:20]) {
		t.Errorf("protocol lines or the secret key leaked into the output:\n%s", out)
	}
}

// script is the remote script of an ssh command.
func script(c host.Command) string { return c.Args[len(c.Args)-1] }

func keys(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestFleetDryRun(t *testing.T) {
	f := newFixture(t)
	f.sim.user["relay-2"], f.sim.noSudo["relay-2"] = true, true
	cfg := f.config(t, generateConfig)
	results, err := f.apply(t, Options{ConfigPath: cfg, Hosts: []string{"relay-1", "relay-2"}, DryRun: true})
	if err != nil {
		t.Fatalf("Apply: %v\n%s", err, f.out)
	}
	if outcomes(results) != "relay-1=ok relay-2=ok" {
		t.Errorf("outcomes = %s", outcomes(results))
	}
	for _, c := range f.sim.calls {
		if strings.HasSuffix(c, " fetch") {
			t.Errorf("a dry run fetched the family key: %q", f.sim.calls)
		}
	}
	for _, c := range f.fake.Commands {
		if c.Name == "ssh" && strings.Contains(script(c), "apply --config") {
			if !strings.Contains(script(c), "--yes --plain --dry-run") || strings.Contains(script(c), "sudo") {
				t.Errorf("dry-run apply = %s", script(c))
			}
		}
	}
	if string(f.sim.uploads["relay-2"]["relay.toml"]) != generateConfig {
		t.Error("a dry run should use the config as is on further hosts")
	}
	out := f.out.String()
	for _, want := range []string{
		"[relay-1] dry run: would fetch the new family key fleet.secret_family_key and import it on the other 1 relays",
		"[relay-2] note: no passwordless sudo; the dry run runs unprivileged",
		"[relay-2] dry run: the real run imports the family key from relay-1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestFleetArchMismatchFailsFast(t *testing.T) {
	f := newFixture(t)
	f.sim.arch["relay-2"] = "aarch64"
	cfg := f.config(t, baseConfig)
	results, err := f.apply(t, Options{ConfigPath: cfg, Hosts: []string{"relay-1", "relay-2", "relay-3"}})
	if err == nil || err.Error() != "1 of 3 relays failed, 1 skipped" {
		t.Errorf("err = %v", err)
	}
	if outcomes(results) != "relay-1=ok relay-2=failed relay-3=skipped" {
		t.Errorf("outcomes = %s", outcomes(results))
	}
	if msg := results[1].Err.Error(); !strings.Contains(msg, "CPU is aarch64") || !strings.Contains(msg, "install.sh") {
		t.Errorf("mismatch message = %q", msg)
	}
	if got := strings.Join(f.sim.calls, "|"); !strings.Contains(got, "relay-2 probe|relay-2 cleanup") || strings.Contains(got, "relay-2 scp") || strings.Contains(got, "relay-3") {
		t.Errorf("calls = %s", got)
	}
	out := f.out.String()
	if !strings.Contains(out, "relay-3  FleetRelay  skipped  stopped after an earlier failure (--keep-going continues)") {
		t.Errorf("summary:\n%s", out)
	}
}

func TestFleetKeepGoing(t *testing.T) {
	f := newFixture(t)
	f.sim.failApply["relay-1"] = true
	f.sim.arch["relay-3"] = "arm64"
	f.fleet.GOARCH = "arm64"
	f.sim.arch["relay-1"], f.sim.arch["relay-2"] = "aarch64", "aarch64"
	cfg := f.config(t, baseConfig)
	results, err := f.apply(t, Options{ConfigPath: cfg, Hosts: []string{"relay-1", "relay-2", "relay-3"}, KeepGoing: true})
	if err == nil || err.Error() != "1 of 3 relays failed, 0 skipped" {
		t.Errorf("err = %v", err)
	}
	if outcomes(results) != "relay-1=failed relay-2=ok relay-3=ok" {
		t.Errorf("outcomes = %s", outcomes(results))
	}
	out := f.out.String()
	for _, want := range []string{
		"[relay-1]       FAILED: boom",
		"[relay-1] FAILED: remote apply failed with exit status 1",
		"  HOST     RELAY       RESULT",
		"  relay-1  FleetRelay  failed  remote apply failed with exit status 1",
		"  relay-2  FleetRelay  ok",
		"  relay-3  FleetRelay  ok",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestFleetFirstFamilyHostFailureSkipsTheRest(t *testing.T) {
	f := newFixture(t)
	f.sim.failApply["relay-1"] = true
	cfg := f.config(t, generateConfig)
	results, err := f.apply(t, Options{ConfigPath: cfg, Hosts: []string{"relay-1", "relay-2"}, KeepGoing: true})
	if err == nil || outcomes(results) != "relay-1=failed relay-2=skipped" {
		t.Fatalf("err = %v, outcomes %s", err, outcomes(results))
	}
	if !strings.Contains(results[1].Err.Error(), "family key could not be shared from relay-1") {
		t.Errorf("skip reason = %v", results[1].Err)
	}
}

func TestFleetBadFetchedKey(t *testing.T) {
	f := newFixture(t)
	f.sim.badKey = true
	cfg := f.config(t, generateConfig)
	results, err := f.apply(t, Options{ConfigPath: cfg, Hosts: []string{"relay-1", "relay-2"}})
	if err == nil || outcomes(results) != "relay-1=failed relay-2=skipped" {
		t.Fatalf("err = %v, outcomes %s", err, outcomes(results))
	}
	if msg := results[0].Err.Error(); !strings.Contains(msg, "applied, but fetching the family key failed") || !strings.Contains(msg, "valid family key") {
		t.Errorf("message = %q", msg)
	}
}

func TestFleetSingleGenerateHostIsAsIs(t *testing.T) {
	f := newFixture(t)
	cfg := f.config(t, generateConfig)
	if _, err := f.apply(t, Options{ConfigPath: cfg, Hosts: []string{"relay-1"}}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(f.sim.calls, "|"), "fetch") {
		t.Error("one host needs no key fetch")
	}
}

func TestFleetImportLocalKey(t *testing.T) {
	f := newFixture(t)
	keyPath := filepath.Join(f.dir, "ops.secret_family_key")
	if err := os.WriteFile(keyPath, testKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "ops.public_family_id"), []byte(testID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := f.config(t, baseConfig+"\n[family]\nmode = \"import\"\nimport_key = \""+keyPath+"\"\n")
	if _, err := f.apply(t, Options{ConfigPath: cfg, Hosts: []string{"relay-1", "relay-2"}}); err != nil {
		t.Fatalf("Apply: %v\n%s", err, f.out)
	}
	for _, h := range []string{"relay-1", "relay-2"} {
		up := f.sim.uploads[h]
		if !bytes.Equal(up["ops.secret_family_key"], testKey) {
			t.Errorf("%s: key not uploaded", h)
		}
		s, err := config.Parse(up["relay.toml"])
		if err != nil || s.Family.ImportKey != tmpFor(h)+"/ops.secret_family_key" || s.Family.FamilyID != testID {
			t.Errorf("%s: derived family %+v, %v", h, s.Family, err)
		}
	}

	// The secret key alone is enough: tor needs no more, and neither do we.
	public := filepath.Join(f.dir, "ops.public_family_id")
	if err := os.Remove(public); err != nil {
		t.Fatal(err)
	}
	if _, err := f.apply(t, Options{ConfigPath: cfg, Hosts: []string{"relay-1"}}); err != nil {
		t.Errorf("without the public file: %v", err)
	}
	if got := string(f.sim.uploads["relay-1"]["ops.public_family_id"]); got != testID+"\n" {
		t.Errorf("uploaded FamilyId %q, want the key's own %q", got, testID)
	}
}

// A FamilyId that is not the key's own would leave every relay in no family
// at all, and the file installed next to the key would hide it from status.
func TestFleetImportRefusesAnotherFamilysID(t *testing.T) {
	f := newFixture(t)
	other := strings.Repeat("F", 42) + "A"
	keyPath := filepath.Join(f.dir, "ops.secret_family_key")
	if err := os.WriteFile(keyPath, testKey, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := baseConfig + "\n[family]\nmode = \"import\"\nimport_key = \"" + keyPath + "\"\n"
	check := func(name, body string) {
		t.Helper()
		_, err := f.apply(t, Options{ConfigPath: f.config(t, body), Hosts: []string{"relay-1", "relay-2"}})
		if err == nil || !strings.Contains(err.Error(), testID) || !strings.Contains(err.Error(), other) {
			t.Errorf("%s: err = %v, want both FamilyIds", name, err)
		}
	}
	check("family.family_id", cfg+"family_id = \""+other+"\"\n")
	if err := os.WriteFile(filepath.Join(f.dir, "ops.public_family_id"), []byte(other+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("public file", cfg)
	if len(f.sim.calls) != 0 {
		t.Errorf("connected despite a bad key: %q", f.sim.calls)
	}
}

func TestFleetSudoNeedsPassword(t *testing.T) {
	f := newFixture(t)
	f.sim.user["relay-1"], f.sim.noSudo["relay-1"] = true, true
	cfg := f.config(t, baseConfig)
	results, err := f.apply(t, Options{ConfigPath: cfg, Hosts: []string{"relay-1"}})
	if err == nil || !strings.Contains(results[0].Err.Error(), "sudo asks for a password") {
		t.Errorf("err = %v, results %+v", err, results)
	}
	if strings.Join(f.sim.calls, "|") != "relay-1 probe|relay-1 cleanup" {
		t.Errorf("calls = %q", f.sim.calls)
	}
}

func TestFleetRejectsBadInput(t *testing.T) {
	f := newFixture(t)
	cfg := f.config(t, baseConfig)
	tests := []struct {
		name string
		opt  Options
		want string
	}{
		{"no hosts", Options{ConfigPath: cfg}, "no hosts"},
		{"option injection", Options{ConfigPath: cfg, Hosts: []string{"-oProxyCommand=sh"}}, "not an ssh destination"},
		{"duplicate", Options{ConfigPath: cfg, Hosts: []string{"a", "a"}}, "listed twice"},
		{"no config", Options{Hosts: []string{"a"}}, "needs --config"},
		{"invalid config", Options{ConfigPath: f.config(t, "[relay]\nnickname = \"bad name\"\n"), Hosts: []string{"a"}}, "relay.nickname"},
	}
	for _, tt := range tests {
		if _, err := f.apply(t, tt.opt); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want %q", tt.name, err, tt.want)
		}
	}
	f.fleet.GOOS = "darwin"
	if _, err := f.apply(t, Options{ConfigPath: f.config(t, baseConfig), Hosts: []string{"a"}}); err == nil || !strings.Contains(err.Error(), "darwin") {
		t.Errorf("darwin: %v", err)
	}
	if len(f.fake.Commands) != 0 {
		t.Errorf("ran commands: %q", f.fake.CommandLines())
	}
}

func TestFleetConnectionFailure(t *testing.T) {
	f := newFixture(t)
	f.fake.Handler = func(c host.Command) (host.Result, error) {
		return host.Result{ExitCode: 255, Output: "ssh: connect to host relay-1 port 22: Connection refused\n"}, &host.ExitError{ExitCode: 255}
	}
	results, err := f.apply(t, Options{ConfigPath: f.config(t, baseConfig), Hosts: []string{"relay-1"}})
	if err == nil || !strings.Contains(results[0].Err.Error(), "could not connect or authenticate") {
		t.Errorf("err = %v, %+v", err, results)
	}
	if !strings.Contains(f.out.String(), "[relay-1] ssh: connect to host relay-1 port 22: Connection refused") {
		t.Errorf("ssh's own error is not shown:\n%s", f.out)
	}
}

func TestValidHost(t *testing.T) {
	for _, ok := range []string{"relay-1", "root@relay-1.example.org", "my_alias", "203.0.113.5", "admin@2001:db8::1", "[2001:db8::1]", "u.ser@h"} {
		if err := ValidHost(ok); err != nil {
			t.Errorf("ValidHost(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-oProxyCommand=x", "relay 1", "relay\n1", "root@-x", "ssh://root@relay:22", "a;b", "$(x)", "a/b", "@relay", "a@b@c", "relay:22", strings.Repeat("a", 256)} {
		if err := ValidHost(bad); err == nil {
			t.Errorf("ValidHost(%q) accepted", bad)
		}
	}
}

func TestDestinations(t *testing.T) {
	tests := []struct{ in, ssh, scp string }{
		{"relay", "relay", "relay:/t/"},
		{"root@relay", "root@relay", "root@relay:/t/"},
		{"root@2001:db8::1", "root@2001:db8::1", "root@[2001:db8::1]:/t/"},
		{"[2001:db8::1]", "2001:db8::1", "[2001:db8::1]:/t/"},
	}
	for _, tt := range tests {
		if got := sshDest(tt.in); got != tt.ssh {
			t.Errorf("sshDest(%q) = %q", tt.in, got)
		}
		if got := scpTarget(tt.in, "/t/"); got != tt.scp {
			t.Errorf("scpTarget(%q) = %q", tt.in, got)
		}
	}
}

func needSh(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
}

// TestFamilyKeyScriptRuns runs the lookup with stubs for id and sudo, as
// root, as a sudo user, and as a user who may not look.
func TestFamilyKeyScriptRuns(t *testing.T) {
	needSh(t)
	key := filepath.Join(t.TempDir(), "it's.secret_family_key")
	bin := t.TempDir()
	stub := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	const noSudo, sudo = "exit 1", `[ "$1" = -n ] && shift && exec "$@"`
	for _, tt := range []struct{ name, uid, sudo, want string }{
		{"root", "0", noSudo, "no"},
		{"sudo user", "1000", sudo, "no"},
		{"no sudo", "1000", noSudo, ""},
		{"root, installed", "0", noSudo, "yes"},
		{"sudo user, installed", "1000", sudo, "yes"},
		{"no sudo, installed", "1000", noSudo, ""},
	} {
		stub("id", "echo "+tt.uid)
		stub("sudo", tt.sudo)
		if strings.Contains(tt.name, "installed") {
			if err := os.WriteFile(key, testKey, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		want := ""
		if tt.want != "" {
			want = "TRS-FAMILY-KEY " + tt.want + "\n"
		}
		out, err := exec.Command("sh", "-c", familyKeyScript(key)).CombinedOutput()
		if err != nil || string(out) != want {
			t.Errorf("%s: %q, %v; want %q", tt.name, out, err, want)
		}
	}
}

func TestShellQuoteRoundTrips(t *testing.T) {
	needSh(t)
	for _, s := range []string{"plain", "", "with space", "it's", `"double" $HOME ` + "`id`", "a\nb", "[glob]*?", "back\\slash", "--flag"} {
		out, err := exec.Command("sh", "-c", "printf %s "+ShellQuote(s)).Output()
		if err != nil || string(out) != s {
			t.Errorf("ShellQuote(%q) -> %q, %v", s, out, err)
		}
	}
}

// TestApplyScriptRuns runs the remote apply script with a stub binary and
// checks the arguments and that the directory is removed afterwards.
func TestApplyScriptRuns(t *testing.T) {
	needSh(t)
	tmp := filepath.Join(t.TempDir(), "tor-relay-setup.abc")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	stub := "#!/bin/sh\nprintf '%s|' \"$@\"\nexit 3\n"
	if err := os.WriteFile(filepath.Join(tmp, "tor-relay-setup"), []byte(stub), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "-c", applyScript(tmp, "", true))
	out, err := cmd.Output()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 3 {
		t.Errorf("exit = %v, want the binary's status 3", err)
	}
	want := "apply|--config|" + tmp + "/relay.toml|--yes|--plain|--dry-run|"
	if string(out) != want {
		t.Errorf("args = %q, want %q", out, want)
	}
	if _, err := os.Stat(tmp); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the remote directory was not removed: %v", err)
	}
}

func TestProbeScriptRuns(t *testing.T) {
	needSh(t)
	t.Setenv("TMPDIR", t.TempDir())
	// Run the script locally instead of over ssh.
	res, err := host.NewLocal().Run(context.Background(), host.Command{Name: "sh", Args: []string{"-c", probeScript}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Output, "TRS-ARCH ") || !strings.Contains(res.Output, "TRS-UID ") || !strings.Contains(res.Output, "TRS-TMP "+os.Getenv("TMPDIR")+"/tor-relay-setup.") {
		t.Errorf("probe output:\n%s", res.Output)
	}
}
