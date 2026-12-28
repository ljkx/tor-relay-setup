package plan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ljkx/tor-relay-setup/internal/family"
	"github.com/ljkx/tor-relay-setup/internal/host"
	"github.com/ljkx/tor-relay-setup/internal/relay"
	"github.com/ljkx/tor-relay-setup/internal/system"
)

func runStep(t *testing.T, s Step, e *Env) ([]string, error) {
	t.Helper()
	rec := &safeRecorder{}
	err := Run(context.Background(), []Step{s}, e, rec.emit)
	return rec.notes(), err
}

// lock_resolv_conf = true locks resolv.conf at the end of the first apply;
// applying the same file again must not trip over the tool's own lock.
func TestExitDNSStepTwiceWithLock(t *testing.T) {
	s := testSetup()
	s.Relay.Mode, s.Exit.Unbound, s.Exit.LockResolvConf = "exit", true, true
	locked := false
	f := host.NewFake()
	f.Files[resolvConf] = []byte("nameserver 192.0.2.53\n")
	f.Handler = func(c host.Command) (host.Result, error) {
		switch c.Name {
		case "lsattr":
			if locked {
				return host.Result{Output: "----i---------e------- /etc/resolv.conf\n"}, nil
			}
			return host.Result{Output: "--------------e------- /etc/resolv.conf\n"}, nil
		case "chattr":
			locked = c.Args[0] == "+i"
		}
		return host.Result{}, nil
	}
	for i := 1; i <= 2; i++ {
		if _, err := runStep(t, exitDNSStep(s), NewEnv(f, testFacts(), s, "test")); err != nil {
			t.Fatalf("apply %d: %v", i, err)
		}
	}
	if !locked {
		t.Error("resolv.conf is no longer locked")
	}

	// Someone else's lock on other content is still left alone.
	f.Files[resolvConf] = []byte("nameserver 192.0.2.53\n")
	if _, err := runStep(t, exitDNSStep(s), NewEnv(f, testFacts(), s, "test")); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Errorf("foreign immutable resolv.conf: err = %v", err)
	}
}

// tor needs only NAME.secret_family_key, so importing one must not demand
// the public ID, and must not trust an ID that belongs to another key.
func TestImportFamilyKeyDerivesID(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "fam.secret_family_key")
	secret := fakeFamilyKey(7)
	if err := os.WriteFile(key, secret, 0o600); err != nil {
		t.Fatal(err)
	}
	want := family.IDFromSecret(secret)
	s := testSetup()
	s.Family.Mode, s.Family.ImportKey = "import", key

	e := NewEnv(host.NewFake(), testFacts(), s, "test")
	if _, err := runStep(t, familyStep(s), e); err != nil || e.FamilyID != want {
		t.Errorf("import without public ID: id %q, err %v; want %q", e.FamilyID, err, want)
	}

	other := family.IDFromSecret(fakeFamilyKey(9))
	if err := os.WriteFile(filepath.Join(dir, "fam.public_family_id"), []byte(other+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runStep(t, familyStep(s), NewEnv(host.NewFake(), testFacts(), s, "test")); err == nil {
		t.Error("a FamilyId of a different key was accepted")
	}
}

// Applying twice must not pile up nftables rules, the rule must win over a
// drop at the end of the chain, and the operator must hear that it is lost
// at reboot.
func TestNFTablesRuleOnce(t *testing.T) {
	s := testSetup()
	facts := testFacts()
	facts.Firewall = system.Firewall{Kind: system.KindNFTables, Active: true, Detail: system.DetailNFTChainFound}
	chain := "table inet filter {\n\tchain input {\n\t\ttcp dport 22 accept\n\t\tcounter drop\n\t}\n}\n"
	added := 0
	f := host.NewFake()
	f.Handler = func(c host.Command) (host.Result, error) {
		if c.Name != "nft" {
			return host.Result{}, nil
		}
		if c.Args[0] == "list" {
			return host.Result{Output: chain}, nil
		}
		added++
		if c.Args[0] != "insert" {
			t.Errorf("%s: a rule added after \"counter drop\" never matches", c)
		}
		chain += c.Args[len(c.Args)-1] + "\n"
		return host.Result{}, nil
	}
	var notes []string
	for range 2 {
		n, err := runStep(t, firewallStep(s, facts, firewallPlan(s, facts)), NewEnv(f, facts, s, "test"))
		if err != nil {
			t.Fatal(err)
		}
		notes = append(notes, n...)
	}
	if added != 1 {
		t.Errorf("%d rules added by two applies, want 1", added)
	}
	if !containsSubstring(notes, "/etc/nftables.conf") {
		t.Errorf("no note that the rule is lost at reboot: %q", notes)
	}
}

// Moving obfs4 off a port below 1024 must give tor its hardening back.
func TestLeavingLowObfs4PortRestoresHardening(t *testing.T) {
	low := obfs4Setup()
	low.Bridge.Obfs4Port = 443
	f := host.NewFake()
	f.Files[appArmorProfile] = []byte("profile")
	f.Files[AppArmorLocal] = []byte("# operator's own line\n")
	f.Files["/proc/net/tcp"] = []byte("   0: 00000000:2329 00000000:0000 0A\n   1: 00000000:01BB 00000000:0000 0A\n   2: 00000000:20FB 00000000:0000 0A\n")
	f.Paths["apparmor_parser"] = true
	if _, err := runStep(t, bridgeStep(low), NewEnv(f, testFacts(), low, "test")); err != nil {
		t.Fatal(err)
	}
	dropIn := "/etc/systemd/system/tor@default.service.d/" + bridgeDropIn
	if _, ok := f.Files[dropIn]; !ok || !strings.Contains(string(f.Files[AppArmorLocal]), "net_bind_service") {
		t.Fatal("low port was not prepared")
	}

	high := low
	high.Bridge.Obfs4Port = 8443
	if _, err := runStep(t, serviceStep(high), NewEnv(f, testFacts(), high, "test")); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Files[dropIn]; ok {
		t.Error("NoNewPrivileges=no is still in place")
	}
	if got := string(f.Files[AppArmorLocal]); got != "# operator's own line\n" {
		t.Errorf("AppArmor rules = %q", got)
	}
}

// Replacing a hand-written torrc says which of its settings are gone.
func TestTorrcStepNamesLostSettings(t *testing.T) {
	s := testSetup()
	f := host.NewFake()
	f.Paths["tor"] = true
	torrc := relay.DefaultInstance().TorrcPath
	f.Files[torrc] = []byte("Nickname Old\nORPort 9001\nDataDirectory /srv/tor\nMyFamily " + strings.Repeat("$"+strings.Repeat("A", 40)+",", 20) + "\n")
	notes, err := runStep(t, torrcStep(s), NewEnv(f, testFacts(), s, "test"))
	if err != nil {
		t.Fatal(err)
	}
	if !containsSubstring(notes, "DataDirectory /srv/tor; MyFamily $AAAA") {
		t.Errorf("notes = %q", notes)
	}
	for _, n := range notes {
		if len(n) > 400 {
			t.Errorf("a note of %d characters: a long MyFamily is not cut", len(n))
		}
	}
	// Applying the result again loses nothing.
	notes, err = runStep(t, torrcStep(s), NewEnv(f, testFacts(), s, "test"))
	if err != nil || containsSubstring(notes, "does not have these settings") {
		t.Errorf("second apply: %v %q", err, notes)
	}
}
