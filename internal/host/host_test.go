package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestLocalWriteFileBacksUpAndIsAtomic(t *testing.T) {
	root := t.TempDir()
	l := &Local{Root: root, Stamp: "20260101T000000Z"}

	ch, err := l.WriteFile("/etc/tor/torrc", []byte("one\n"), FileOptions{Mode: 0o644, Backup: true})
	if err != nil || !ch.Created {
		t.Fatalf("first write: %+v %v", ch, err)
	}
	ch, err = l.WriteFile("/etc/tor/torrc", []byte("one\n"), FileOptions{Backup: true})
	if err != nil || !ch.Unchanged {
		t.Fatalf("identical write should be unchanged: %+v %v", ch, err)
	}
	ch, err = l.WriteFile("/etc/tor/torrc", []byte("two\n"), FileOptions{Backup: true})
	if err != nil || ch.BackupOf != "/etc/tor/torrc.bak.20260101T000000Z" {
		t.Fatalf("changed write should back up: %+v %v", ch, err)
	}
	backup, _ := os.ReadFile(filepath.Join(root, ch.BackupOf))
	current, _ := os.ReadFile(filepath.Join(root, "/etc/tor/torrc"))
	if string(backup) != "one\n" || string(current) != "two\n" {
		t.Fatalf("backup=%q current=%q", backup, current)
	}

	// A second backup in the same run gets a numeric suffix.
	ch, _ = l.WriteFile("/etc/tor/torrc", []byte("three\n"), FileOptions{Backup: true})
	if ch.BackupOf != "/etc/tor/torrc.bak.20260101T000000Z.1" {
		t.Fatalf("second backup path = %q", ch.BackupOf)
	}
	leftovers, _ := filepath.Glob(filepath.Join(root, "etc/tor/.torrc.tmp-*"))
	if len(leftovers) != 0 {
		t.Fatalf("temporary files left behind: %v", leftovers)
	}
}

// Without root a test can only give a file another of its own groups; the
// owner goes the same way.
func TestLocalWriteFileKeepsOwner(t *testing.T) {
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	groups = slices.DeleteFunc(groups, func(g int) bool { return g == os.Getegid() })
	if len(groups) == 0 {
		t.Skip("needs a user with a second group")
	}
	p := filepath.Join(t.TempDir(), "serve.toml")
	for _, tt := range []struct {
		opt  FileOptions
		want int
	}{
		{FileOptions{Mode: 0o600, KeepOwner: true}, groups[0]},
		{FileOptions{Mode: 0o600}, os.Getegid()},
	} {
		if err := os.WriteFile(p, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(p, -1, groups[0]); err != nil {
			t.Fatal(err)
		}
		if _, err := NewLocal().WriteFile(p, []byte("new"), tt.opt); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if gid := int(info.Sys().(*syscall.Stat_t).Gid); gid != tt.want {
			t.Errorf("%+v: group %d, want %d", tt.opt, gid, tt.want)
		}
	}
}

func TestFakeWriteFileOwners(t *testing.T) {
	f := NewFake()
	write := func(data string, opt FileOptions, want string) {
		t.Helper()
		if _, err := f.WriteFile("/x", []byte(data), opt); err != nil || f.Owners["/x"] != want {
			t.Errorf("%q %+v: owner %q, want %q (%v)", data, opt, f.Owners["/x"], want, err)
		}
	}
	write("1", FileOptions{Owner: "svc"}, "svc")
	write("2", FileOptions{KeepOwner: true}, "svc")
	write("3", FileOptions{KeepOwner: true, Owner: "other"}, "other")
	write("4", FileOptions{}, "")
	write("4", FileOptions{Owner: "svc", Mode: 0o600}, "svc") // unchanged content, fixed owner
	if f.Modes["/x"] != 0o600 {
		t.Errorf("mode %o", f.Modes["/x"])
	}
}

func TestLocalRunFeedsStdin(t *testing.T) {
	l := NewLocal()
	res, err := l.Run(context.Background(), Command{Name: "sh", Args: []string{"-c", "tr a-z A-Z"}, Stdin: []byte("secret body\n")})
	if err != nil || res.Output != "SECRET BODY\n" {
		t.Fatalf("output %q, %v", res.Output, err)
	}
	// Without Stdin the program reads the null device and sees EOF at once.
	res, err = l.Run(context.Background(), Command{Name: "sh", Args: []string{"-c", "wc -c"}})
	if err != nil || strings.TrimSpace(res.Output) != "0" {
		t.Fatalf("output %q, %v", res.Output, err)
	}
	if s := (Command{Name: "sendmail", Args: []string{"-t"}, Stdin: []byte("To: x")}).String(); s != "sendmail -t" {
		t.Fatalf("String() = %q; stdin must not be shown", s)
	}
}

func TestLocalStreamCapturesOutputStatusFDAndExitCode(t *testing.T) {
	l := NewLocal()
	var lines, status []string
	res, err := l.Stream(context.Background(), Command{
		Name:     "sh",
		Args:     []string{"-c", "echo out; echo err >&2; echo 'pmstatus:tor:50:Installing' >&3; exit 3"},
		StatusFD: func(s string) { status = append(status, s) },
	}, func(s string) { lines = append(lines, s) })

	if res.ExitCode != 3 || err == nil {
		t.Fatalf("exit=%d err=%v", res.ExitCode, err)
	}
	if !strings.Contains(err.Error(), "status 3") {
		t.Fatalf("error should mention exit status: %v", err)
	}
	if strings.Join(lines, ",") != "out,err" && strings.Join(lines, ",") != "err,out" {
		t.Fatalf("lines = %v", lines)
	}
	if len(status) != 1 || status[0] != "pmstatus:tor:50:Installing" {
		t.Fatalf("status fd lines = %v", status)
	}
}

// A daemon that a command leaves behind keeps its output or fd 3 open. That
// must neither hang the step nor make a successful command fail.
func TestBackgroundChild(t *testing.T) {
	old := waitDelay
	waitDelay = 100 * time.Millisecond
	t.Cleanup(func() { waitDelay = old })
	for name, c := range map[string]Command{
		"output": {Name: "sh", Args: []string{"-c", "echo done; sleep 3 & exit 0"}},
		"fd 3":   {Name: "sh", Args: []string{"-c", "echo done; sleep 3 >/dev/null 2>&1 & exit 0"}, StatusFD: func(string) {}},
	} {
		start := time.Now()
		res, err := NewLocal().Run(context.Background(), c)
		if err != nil || strings.TrimSpace(res.Output) != "done" {
			t.Errorf("%s: a successful command returned %q, %v", name, res.Output, err)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: returned after %v although the command exited at once", name, d)
		}
	}
}

func TestCancelledCommandSaysSo(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := NewLocal().Run(ctx, Command{Name: "sleep", Args: []string{"3"}}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want the reason it was stopped", err)
	}
}

// A secret key file with the right content but mode 0644 must not stay so.
func TestUnchangedFileGetsItsMode(t *testing.T) {
	l := &Local{Root: t.TempDir(), Stamp: "x"}
	key := filepath.Join(l.Root, "key")
	if err := os.WriteFile(key, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	mode := func() os.FileMode {
		fi, err := os.Stat(key)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode().Perm()
	}
	if _, err := l.WriteFile("/key", []byte("secret"), FileOptions{}); err != nil || mode() != 0o644 {
		t.Errorf("no mode asked for: %v, mode %v", err, mode())
	}
	if ch, err := l.WriteFile("/key", []byte("secret"), FileOptions{Mode: 0o600}); err != nil || !ch.Unchanged || mode() != 0o600 {
		t.Errorf("mode 0600 asked for: %v, mode %v", err, mode())
	}
}

func TestDryRunRunsReadsButNotWrites(t *testing.T) {
	root := t.TempDir()
	var events []Event
	l := &Local{Root: root, Stamp: "X", Observe: func(e Event) { events = append(events, e) }}
	d := NewDryRun(l)

	res, err := d.Run(context.Background(), Command{Name: "echo", Args: []string{"read"}})
	if err != nil || strings.TrimSpace(res.Output) != "read" {
		t.Fatalf("read-only command should run: %q %v", res.Output, err)
	}
	marker := filepath.Join(root, "ran")
	if _, err := d.Run(context.Background(), Command{Name: "touch", Args: []string{marker}, Mutates: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("mutating command ran during a dry run")
	}
	ch, err := d.WriteFile("/etc/x", []byte("x"), FileOptions{})
	if err != nil || !ch.Created {
		t.Fatalf("dry write: %+v %v", ch, err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/x")); err == nil {
		t.Fatal("file written during a dry run")
	}
	var dry int
	for _, e := range events {
		if e.Dry {
			dry++
		}
	}
	if dry != 2 {
		t.Fatalf("expected 2 dry events, got %d: %+v", dry, events)
	}
}

func TestQuote(t *testing.T) {
	cases := map[string]string{
		"plain":        "plain",
		"":             "''",
		"two words":    "'two words'",
		"it's":         `'it'\''s'`,
		"a=b/c:d":      "a=b/c:d",
		"$(rm -rf /)":  "'$(rm -rf /)'",
		"Tor relay OR": "'Tor relay OR'",
	}
	for in, want := range cases {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %q, want %q", in, got, want)
		}
	}
}
