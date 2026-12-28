package tui

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/ljkx/tor-relay-setup/internal/config"
	"github.com/ljkx/tor-relay-setup/internal/fleet"
	"github.com/ljkx/tor-relay-setup/internal/host"
	"github.com/ljkx/tor-relay-setup/internal/plan"
	"github.com/ljkx/tor-relay-setup/internal/status"
)

func TestConsoleOpensTheGivenInstance(t *testing.T) {
	a, f := appWith(map[string]string{torrcPath: relayOneTorrc, torrcTwoPath: relayTwoTorrc})
	a.opt.Instance = "relay2"
	c, err := consoleFor(a.opt)
	if err != nil {
		t.Fatal(err)
	}
	a.screen = c
	pump(a, c.init(a))
	next, _ := c.update(a, keyMsg("s")) // Restart Tor
	finishTask(t, a, next)
	if !f.Ran("restart", "tor@relay2") || f.Ran("restart", "tor@default") {
		t.Errorf("--instance relay2, then Restart ran %q", f.CommandLines())
	}

	a.opt.Instance = "nope"
	if _, err := consoleFor(a.opt); err == nil || !strings.Contains(err.Error(), "relay2") {
		t.Errorf("unknown instance: %v, want an error that lists the known ones", err)
	}
}

// Before the first report the console does not know which relay it is on.
func TestConsoleWaitsForTheFirstReport(t *testing.T) {
	a, f := appWith(map[string]string{torrcPath: stockTorrc, torrcTwoPath: relayTwoTorrc})
	c := newConsole()
	a.screen = c
	refresh := c.init(a)
	for _, k := range []string{"e", "p", "s", "f", "enter"} {
		if next, cmd := c.update(a, keyMsg(k)); next != screen(c) {
			t.Errorf("%s before the first report opened %T", k, next)
		} else if k == "e" {
			if msg, _ := cmd().(toastMsg); !strings.Contains(string(msg), "Still checking") {
				t.Errorf("no word about why e did nothing: %q", msg)
			}
		}
	}
	if len(f.CommandLines()) != 0 && f.Ran("tor@default") {
		t.Errorf("ran %q", f.CommandLines())
	}
	pump(a, refresh)
	if c.selected().Name != "relay2" {
		t.Fatalf("selected %q", c.selected().Name)
	}
	hit(a, "e")
	typeText(a, "X")
	if tk := submit(t, a); tk.err != nil {
		t.Fatal(tk.err)
	}
	if got := string(f.Files[torrcTwoPath]); got != strings.Replace(relayTwoTorrc, "RelayTwo", "RelayTwoX", 1) {
		t.Errorf("relay2's torrc after changing its nickname:\n%s", got)
	}
	if string(f.Files[torrcPath]) != stockTorrc {
		t.Errorf("the default torrc changed:\n%s", f.Files[torrcPath])
	}
}

func TestEditChangesOnlyWhatChanged(t *testing.T) {
	for name, rest := range map[string]string{
		"daily accounting": "AccountingStart day 00:00\nAccountingRule sum\nAccountingMax 300 GBytes\n",
		"billing day":      "AccountingStart month 15 00:00\nAccountingMax 9000 GBytes\n",
		"bits":             "RelayBandwidthRate 20000 KBits\nRelayBandwidthBurst 40000 KBits\n",
		"fraction":         "RelayBandwidthRate 2.5 MBytes\nRelayBandwidthBurst 5 MBytes\n",
		"metrics on a VPN": "MetricsPort 10.8.0.1:9035\nMetricsPortPolicy accept 10.8.0.0/24\n",
		"own comments":     "RelayBandwidthRate 1 MBytes # my limit\nSandbox 1 # hardening\n",
	} {
		t.Run(name, func(t *testing.T) {
			a, f := appWith(map[string]string{torrcPath: relayOneTorrc + rest})
			c := liveConsole(a)
			next, cmd := newEditView(a, c)
			a.screen = next
			pump(a, cmd)
			typeText(a, "X")
			if tk := submit(t, a); tk.err != nil {
				t.Fatal(tk.err)
			}
			want := strings.Replace(relayOneTorrc, "RelayOne", "RelayOneX", 1) + rest
			if got := string(f.Files[torrcPath]); got != want {
				t.Errorf("changing the nickname gave\n%s\nwant\n%s", got, want)
			}
		})
	}
}

func TestBackupHasIdentityAndFamilyKeys(t *testing.T) {
	a, f := appWith(map[string]string{
		torrcPath:                         relayOneTorrc + "FamilyKeyDirectory /etc/tor/family\n",
		"/var/lib/tor/keys/secret_id_key": "rsa",
	})
	f.Dry = true
	c := newConsole()
	a.screen = c
	c.background(a, reportMsg(status.Collect(context.Background(), f, status.Options{})))
	next, _ := c.update(a, keyMsg("b"))
	tk := finishTask(t, a, next)
	for _, dir := range []string{"/var/lib/tor/keys", "/etc/tor/family"} {
		if !strings.Contains(tk.summary, dir) {
			t.Errorf("backup lacks %s: %q", dir, tk.summary)
		}
	}
}

func TestArchiveDirsKeepsBoth(t *testing.T) {
	root := t.TempDir()
	identity, fam := filepath.Join(root, "tor", "keys"), filepath.Join(root, "family", "keys")
	for p, s := range map[string]string{identity + "/secret_id_key": "rsa", fam + "/a.secret_family_key": "family"} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(root, "backup.tar.gz")
	if err := archiveDirs([]string{identity, fam}, target, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(target); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode of the archive: %v %v", fi.Mode(), err)
	}
	f, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for tr := tar.NewReader(gz); ; {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if data, _ := io.ReadAll(tr); len(data) > 0 {
			got[hdr.Name] = string(data)
		}
	}
	if len(got) != 2 || got["keys/secret_id_key"] != "rsa" || got["family-keys/a.secret_family_key"] != "family" {
		t.Errorf("archive holds %q", got)
	}

	missing := filepath.Join(root, "broken.tar.gz")
	if err := archiveDirs([]string{identity, filepath.Join(root, "gone")}, missing, func(string) {}); err == nil {
		t.Error("a missing directory was not reported")
	} else if _, err := os.Stat(missing); err == nil {
		t.Error("half an archive was left behind")
	}
}

// Two changes in a row, the second while the console still shows the report
// from before the first.
func TestFamilyChangeOnOldReport(t *testing.T) {
	a, f := appWith(map[string]string{torrcPath: relayOneTorrc + "FamilyId " + famID("A") + "\nFamilyId " + famID("B") + "\nFamilyId " + famID("C") + "\n"})
	c := newConsole()
	a.screen = c
	c.background(a, reportMsg(status.Collect(context.Background(), f, status.Options{})))
	for _, id := range []string{famID("A"), famID("B")} {
		v := newFamilyView(a, c)
		v.mode, v.remove = "remove", id
		next, _ := v.run(a)
		finishTask(t, a, next)
	}
	if got := string(f.Files[torrcPath]); got != relayOneTorrc+"FamilyId "+famID("C")+"\n" && (strings.Contains(got, famID("A")) || strings.Contains(got, famID("B")) || !strings.Contains(got, famID("C"))) {
		t.Errorf("after removing A, then B:\n%s", got)
	}
}

func TestIdentityKeysShortcut(t *testing.T) {
	a := testApp()
	c := liveConsole(a)
	if next, _ := c.update(a, keyMsg("k")); next == screen(c) {
		t.Errorf("k stayed on the console, cursor on %q", c.actions[c.cursor].label)
	} else if _, ok := next.(*keysView); !ok {
		t.Errorf("k opened %T", next)
	}
}

// The prompt says that any key but y cancels.
func TestReviewEnterDoesNotApply(t *testing.T) {
	a := testApp()
	a.opt.DryRun = true
	a.opt.Host.(*host.Fake).Dry = true
	r := newReview(a, testSetup(), nil)
	a.screen = r
	r.update(a, keyMsg("enter"))
	if !r.confirm {
		t.Fatal("no confirmation")
	}
	if next, _ := r.update(a, keyMsg("enter")); next != screen(r) || r.confirm {
		t.Errorf("Enter on the confirmation: %T, still asking %v", next, r.confirm)
	}
	r.update(a, keyMsg("enter"))
	next, _ := r.update(a, keyMsg("y"))
	ap, ok := next.(*apply)
	if !ok {
		t.Fatalf("y gave %T", next)
	}
	ap.interrupt()
}

func TestReviewNamesLostSettings(t *testing.T) {
	a, _ := appWith(map[string]string{torrcPath: relayOneTorrc + "DataDirectory /srv/tor\n"})
	a.width, a.height = 100, 60
	a.screen = newReview(a, testSetup(), nil)
	if v := shown(a); !strings.Contains(v, "Not carried over") || !strings.Contains(v, "DataDirectory /srv/tor") {
		t.Errorf("review does not say that DataDirectory is lost:\n%s", v)
	}
}

func TestKeepLimitsStaysOffered(t *testing.T) {
	a := testApp()
	s := testSetup()
	s.Bandwidth.Mode, s.Bandwidth.RateKBytes, s.Bandwidth.BurstKBytes = config.BandwidthCustom, 12345, 23456
	w := newWizard(a, s)
	w.ans.BandwidthMode = "steady" // the operator tries another mode, then goes back
	next, _ := newReview(a, w.ans.setup(), w).update(a, keyMsg("b"))
	back := next.(*wizard)
	offered := false
	for _, o := range bandwidthOptions(back.ans.KeepLimits) {
		offered = offered || o.Value == config.BandwidthCustom
	}
	if !offered {
		t.Error(`"Keep the current limits from torrc" is gone after going back`)
	}
}

func TestFleetDetailShortFingerprint(t *testing.T) {
	a := testApp()
	v := newFleetView(FleetOptions{Inventory: fleet.Inventory{Entries: []fleet.Entry{fleetEntry(1, "root@r1", "default", "R1")}}})
	a.screen, a.fleet = v, v
	a.Update(fleetProbeMsg(hostProbe(t, "root@r1", relayJSON{nick: "R1", fp: "ABCDEF", version: "0.4.9.3", active: true})))
	a.Update(keyMsg("enter"))
	if s := shown(a); !strings.Contains(s, "ABCDEF") {
		t.Errorf("detail view:\n%s", s)
	}
}

func TestFleetDetailStaysOnItsRelay(t *testing.T) {
	a := testApp()
	v := liveFleet(t, a)
	for fleetSorts[v.sortBy].name != "warnings" {
		hit(a, "s")
	}
	hit(a, "enter")
	open := func() string {
		_ = a.View()
		return v.rows()[v.cursor].Nickname()
	}
	before := open()
	a.Update(fleetProbeMsg(hostProbe(t, "root@relay1.example.org",
		relayJSON{nick: "MyRelay1", fp: fleetFP("1"), version: "0.4.9.3", active: true, warnings: []string{"a", "b", "c"}})))
	if after := open(); after != before {
		t.Errorf("the open detail view went from %s to %s without a key press", before, after)
	}
}

func TestIPv6FailureIsShown(t *testing.T) {
	a := testApp()
	a.width, a.height = 120, 60
	c := liveConsole(a)
	c.report.Relay.IPv6 = true
	c.report.Reachability.IPv4, c.report.Reachability.IPv6 = true, false
	c.report.Reachability.Failed, c.report.Reachability.FailedFamily = true, "IPv6"
	if v := shown(a); !strings.Contains(v, "not reachable over IPv6") {
		t.Errorf("console:\n%s", v)
	}
}

// The reason of a failed apply must be on the screen, whatever its size and
// however many steps there are.
func TestApplyErrorIsVisible(t *testing.T) {
	exit := testSetup()
	exit.Relay.Mode, exit.Exit.ProviderPermission = "exit", true
	for name, s := range map[string]config.Setup{"guard": testSetup(), "exit": exit} {
		for _, height := range []int{24, 30, 40, 50} {
			a := testApp()
			a.width, a.height = 80, height
			ap := newApply(a, s)
			a.screen = ap
			for i := range len(ap.steps) - 1 {
				ap.handle(plan.Event{Kind: plan.StepStarted, Step: i})
				if i == len(ap.steps)-2 {
					ap.handle(plan.Event{Kind: plan.StepFailed, Step: i, Text: "boom"})
					break
				}
				ap.handle(plan.Event{Kind: plan.StepNote, Step: i, Text: "some note"})
				ap.handle(plan.Event{Kind: plan.StepFinished, Step: i})
			}
			ap.logPath = "/var/log/tor-relay-setup/x.log"
			ap.update(a, applyDoneMsg{err: context.DeadlineExceeded})
			if v := shown(a); !strings.Contains(v, "deadline exceeded") || !strings.Contains(v, "/var/log") {
				t.Errorf("%s, 80x%d, %d steps: the error is off screen:\n%s", name, height, len(ap.steps), v)
			}
		}
	}
}

func TestRunningStepIsVisible(t *testing.T) {
	a := testApp()
	a.width, a.height = 80, 24
	ap := newApply(a, testSetup())
	a.screen = ap
	for i := range ap.steps {
		ap.handle(plan.Event{Kind: plan.StepStarted, Step: i})
		if v := shown(a); !strings.Contains(v, ap.steps[i].Title) {
			t.Fatalf("step %d (%s) runs off screen:\n%s", i, ap.steps[i].Title, v)
		}
		ap.handle(plan.Event{Kind: plan.StepNote, Step: i, Text: "some note"})
		ap.handle(plan.Event{Kind: plan.StepFinished, Step: i})
	}
}

// The first Ctrl+C stops the work and quits once it has cleaned up; a second
// one does not wait.
func TestCtrlCStopsTheWork(t *testing.T) {
	start := func(work func(ctx context.Context)) (*App, *task) {
		a := testApp()
		c := liveConsole(a)
		next, _ := newTask(a, c, "Job", func(ctx context.Context, _ host.Host, _ func(string), _ func(float64, string)) (string, error) {
			work(ctx)
			return "", ctx.Err()
		})
		a.screen = next
		return a, next.(*task)
	}
	quits := func(cmd tea.Cmd) bool {
		if cmd == nil {
			return false
		}
		ch := make(chan tea.Msg, 1)
		go func() { ch <- cmd() }()
		select {
		case msg := <-ch:
			_, ok := msg.(tea.QuitMsg)
			return ok
		case <-time.After(100 * time.Millisecond):
			return false
		}
	}

	cleaned := false
	a, tk := start(func(ctx context.Context) { <-ctx.Done(); cleaned = true })
	if _, cmd := a.Update(keyMsg("ctrl+c")); quits(cmd) {
		t.Error("quit before the work could clean up")
	}
	var last tea.Cmd
	for tk.running {
		_, last = a.Update(tk.listen()())
	}
	if !cleaned || !quits(last) {
		t.Errorf("after the work ended: cleaned up %v, quits %v", cleaned, quits(last))
	}

	release := make(chan struct{})
	a, _ = start(func(context.Context) { <-release })
	a.Update(keyMsg("ctrl+c"))
	if _, cmd := a.Update(keyMsg("ctrl+c")); !quits(cmd) {
		t.Error("a second Ctrl+C still waits")
	}
	close(release)
}

func TestWizardGoesBackFromUnfinishedAnswers(t *testing.T) {
	exit := testSetup()
	exit.Relay.Mode = "exit"
	noContact := testSetup()
	noContact.Relay.Contact = ""
	certbot := webTunnelSetup()
	certbot.Bridge.CertbotAgreeTOS = false
	for field, tt := range map[string]struct {
		setup   config.Setup
		page    string // the start of the page's field keys
		problem string
	}{
		"exit.permission":     {exit, "exit.", "exits need provider permission"},
		"contact.email":       {noContact, "contact.", "email"},
		"bridge.certbotagree": {certbot, "bridge.certbot", "Let's Encrypt"},
	} {
		a := testApp()
		a.width, a.height = 120, 60
		w := startWizard(a, tt.setup)
		enterUntil(t, a, w, field)
		hit(a, "enter", "enter", "enter") // a page with an unfinished answer does not end
		if !strings.HasPrefix(focusKey(w), tt.page) || !strings.Contains(shown(a), tt.problem) {
			t.Errorf("%s: an unfinished answer was accepted, or nothing says why not (on %s):\n%s", field, focusKey(w), shown(a))
		}
		for range 7 {
			hit(a, "shift+tab")
		}
		if strings.HasPrefix(focusKey(w), tt.page) {
			t.Errorf("shift+tab does not leave the page of %s", field)
		}
	}
}

func TestWizardFitsSmallTerminals(t *testing.T) {
	exit := testSetup()
	exit.Relay.Mode, exit.Exit.ProviderPermission, exit.Exit.Policy = "exit", true, "custom"
	exit.Exit.CustomPolicy = []string{"accept *:443", "reject *:*"}
	for name, s := range map[string]config.Setup{"guard": testSetup(), "webtunnel": webTunnelSetup(), "obfs4": bridgeSetup(), "exit": exit} {
		a := testApp()
		a.width, a.height = 80, 24
		w := startWizard(a, s)
		for range 40 {
			if a.screen != screen(w) {
				break
			}
			if v := shown(a); !strings.Contains(v, "┃") {
				t.Errorf("%s: the focused field %s is off screen at 80x24:\n%s", name, focusKey(w), v)
			}
			hit(a, "enter")
		}
		if _, ok := a.screen.(*review); !ok {
			t.Errorf("%s: Enter through valid answers ends on %T, field %s", name, a.screen, focusKey(w))
		}
	}

	a := testApp()
	a.width, a.height = 80, 24
	s := testSetup()
	s.Relay.Nickname = ""
	w := startWizard(a, s)
	enterUntil(t, a, w, "relay.nickname")
	hit(a, "enter")
	if v := shown(a); !strings.Contains(v, "1–19 letters or digits") {
		t.Errorf("why the nickname is refused is off screen at 80x24:\n%s", v)
	}
}

func TestWizardShowsTheIPv6Test(t *testing.T) {
	a := testApp()
	a.width, a.height = 100, 50
	a.checks = Checks{}
	w := startWizard(a, testSetup())
	f := testFacts()
	f.IPv6 = []string{"2001:db8::5"}
	f.Codename = "" // no lookups on the network
	a.Update(factsMsg{facts: f})
	pump(a, w.form.Init())
	a.Update(ipv6Msg{reachable: 0, total: 9})
	enterUntil(t, a, w, "network.ipv6")
	if v := shown(a); !strings.Contains(v, "0/9") {
		t.Errorf("the choice does not say that the IPv6 test failed:\n%s", v)
	}
}

// A valid relay.toml must get through the wizard with Enter alone.
func TestWizardAcceptsAValidConfig(t *testing.T) {
	s, err := config.Parse([]byte("[relay]\nnickname=\"R\"\ncontact=\"x\"\n[bandwidth]\nmode=\"manual\"\nrate_mbit=50\n"))
	if err == nil {
		err = s.Validate()
	}
	if err != nil {
		t.Fatal(err)
	}
	a := testApp()
	w := startWizard(a, s)
	for range 40 {
		if a.screen != screen(w) {
			return
		}
		hit(a, "enter")
	}
	t.Errorf("stuck on %s", focusKey(w))
}

func TestTinyTerminals(t *testing.T) {
	for _, size := range [][2]int{{0, 0}, {1, 1}, {10, 3}, {20, 5}, {40, 10}} {
		a := testApp()
		a.width, a.height = size[0], size[1]
		w := startWizard(a, testSetup())
		for range 30 {
			_ = a.View()
			if a.screen != screen(w) {
				break
			}
			hit(a, "enter")
		}
		c := liveConsole(a)
		for _, k := range []string{"e", "f", "x", "l", "k"} {
			a.screen = c
			hit(a, k)
			_ = a.View()
		}
		v := liveFleet(t, a)
		_ = a.View()
		v.detail = true
		_ = a.View()
	}
}

// A screen taller than the terminal can be paged to its end.
func TestPaging(t *testing.T) {
	a := testApp()
	a.width, a.height = 80, 24
	liveConsole(a)
	if v := shown(a); !strings.Contains(v, "q  Quit") || !strings.Contains(v, "pgup/pgdn") {
		t.Errorf("the menu or the paging hint is off screen at 80x24:\n%s", v)
	}
	for range 10 {
		hit(a, "pgdown")
	}
	if v := shown(a); !strings.Contains(v, "Heartbeat") {
		t.Errorf("the end of the console cannot be reached:\n%s", v)
	}
}

func TestDryRunBadgeOutlastsTheRest(t *testing.T) {
	a := testApp()
	a.opt.DryRun = true
	a.height = 30
	for _, width := range []int{40, 60, 80, 120} {
		a.width = width
		liveConsole(a)
		if v := shown(a); !strings.Contains(v, "DRY RUN") {
			t.Errorf("width %d: nothing says that this is a dry run:\n%s", width, strings.SplitN(v, "\n", 2)[0])
		}
	}
}

// responder answers plain prompts, and echoes like a terminal: the answer that
// belongs to the title of the last question, or Enter.
type responder struct {
	out     *strings.Builder
	answers map[string]string
	asked   map[string]int
	stuck   string
}

var errStuck = errors.New("the same question again and again")

func (r *responder) Read(p []byte) (int, error) {
	lines := strings.Split(strip(r.out.String()), "\n")
	title := ""
	for i := len(lines) - 1; i > 0; i-- {
		if lines[i-1] == "" && lines[i] != "" {
			title = lines[i]
			break
		}
	}
	if r.asked[title]++; r.asked[title] > 5 {
		r.stuck = title
		return 0, errStuck
	}
	answer := ""
	for q, a := range r.answers {
		if strings.HasPrefix(title, q) {
			answer = a
		}
	}
	r.out.WriteString(answer + "\n")
	return copy(p, answer+"\n"), nil
}

func plainHost() *host.Fake {
	f := host.NewFake()
	f.Files["/etc/os-release"] = []byte("ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\nPRETTY_NAME=\"Debian GNU/Linux 12\"\n")
	return f
}

func TestPlainSetupAsksOnlyWhatApplies(t *testing.T) {
	out := &strings.Builder{}
	in := &responder{out: out, asked: map[string]int{}, answers: map[string]string{
		"Relay nickname": "MyRelay", "Operator email": "ops@example.org", "Monthly traffic quota": "10TB",
		"Apply these changes now?": "n",
	}}
	err := RunSetupPlain(Options{Host: plainHost(), Version: "vtest", DryRun: true}, in, out)
	if !errors.Is(err, ErrAborted) || in.stuck != "" {
		t.Errorf("setup ended with %v, stuck on %q", err, in.stuck)
	}
	s := out.String()
	for _, q := range []string{"provider allow Tor exits", "WebTunnel website", "Path to NAME.secret_family_key"} {
		if strings.Contains(s, q) {
			t.Errorf("a guard relay is asked %q", q)
		}
	}
	if !strings.Contains(s, "Planned changes for MyRelay (guard)") {
		t.Errorf("no plan at the end:\n%s", s)
	}
}

func TestPlainSetupEnterKeepsThePrefill(t *testing.T) {
	out := &strings.Builder{}
	in := &responder{out: out, asked: map[string]int{}, answers: map[string]string{"Apply these changes now?": "n"}}
	s := testSetup()
	err := RunSetupPlain(Options{Host: plainHost(), Version: "vtest", DryRun: true, Prefill: &s}, in, out)
	if !errors.Is(err, ErrAborted) || in.stuck != "" {
		t.Errorf("setup ended with %v, stuck on %q", err, in.stuck)
	}
	if !strings.Contains(out.String(), "Planned changes for "+s.Relay.Nickname) {
		t.Errorf("the prefilled nickname is gone:\n%s", out.String())
	}
}

// Piped answers must not turn into a yes when they run out.
func TestPlainInputThatEnds(t *testing.T) {
	out := &strings.Builder{}
	s := testSetup()
	err := RunApplyPlain(Options{Host: plainHost(), Version: "vtest", DryRun: true}, s, testFacts(), false, strings.NewReader(""), out)
	if !errors.Is(err, ErrAborted) || strings.Contains(out.String(), "would run") {
		t.Errorf("err %v:\n%s", err, out.String())
	}
}

func TestPrompter(t *testing.T) {
	first, second, note, hidden, sure := "one", "", "old note", "", false
	groups := []*questionGroup{
		newGroup(newInput().Title("First").Value(&first).Validate(func(s string) error {
			if s == "bad" {
				return errors.New("not that one")
			}
			return nil
		})),
		newGroup(newInput().Title("Hidden").Value(&hidden)).WithHideFunc(func() bool { return true }),
		newGroup(newInput().Title("Second").Value(&second), newInput().Title("Note").Value(&note)),
		newGroup(newYesNo().Title("Sure?").Value(&sure)),
	}
	out := &strings.Builder{}
	// Enter keeps First; < on Second goes back over the hidden group; a bad
	// answer is asked again; - clears the note; maybe is neither yes nor no.
	in := "\n<\nbad\nnew\ntwo\n-\nmaybe\ny\n"
	if err := newPrompter(strings.NewReader(in), out).run(groups); err != nil {
		t.Fatal(err)
	}
	if got := []string{first, second, note, hidden}; !slices.Equal(got, []string{"new", "two", "", ""}) || !sure {
		t.Errorf("answers %q, sure %v\n%s", got, sure, out)
	}
	for _, want := range []string{"[one] >", "not that one", "answer y or n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if strings.Contains(out.String(), "Hidden") {
		t.Error("a hidden question was asked")
	}
	if err := newPrompter(strings.NewReader("x\n"), io.Discard).run(groups); !errors.Is(err, ErrAborted) {
		t.Errorf("input that ends: %v", err)
	}
}
