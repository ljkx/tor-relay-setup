package tui

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/ljkx/tor-relay-setup/internal/config"
	"github.com/ljkx/tor-relay-setup/internal/host"
)

// The helpers in this file drive the app through its keys, the way an
// operator does.

const (
	relayOneTorrc = "Nickname RelayOne\nContactInfo x\nORPort 9001\nExitRelay 0\n"
	relayTwoTorrc = "Nickname RelayTwo\nContactInfo x\nORPort 9002\nExitRelay 0\n"
	stockTorrc    = "## Configuration file for a typical Tor user\n#SocksPort 9050\n"

	torrcPath    = "/etc/tor/torrc"
	torrcTwoPath = "/etc/tor/instances/relay2/torrc"
)

// appWith is an app on a host with these files.
func appWith(files map[string]string) (*App, *host.Fake) {
	a := testApp()
	f := a.opt.Host.(*host.Fake)
	f.Paths["tor"] = true
	for p, s := range files {
		f.Files[p] = []byte(s)
	}
	return a, f
}

// pump runs cmd like Bubble Tea would, with batches and sequences expanded,
// and feeds every message that arrives quickly back into the app. Timers,
// blinking cursors and blocked listeners are left alone.
func pump(a *App, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	ch := make(chan tea.Msg, 1)
	go func() { ch <- cmd() }()
	select {
	case msg := <-ch:
		feed(a, msg)
	case <-time.After(30 * time.Millisecond):
	}
}

func feed(a *App, msg tea.Msg) {
	if msg == nil {
		return
	}
	v := reflect.ValueOf(msg)
	if v.Kind() == reflect.Slice && v.Type().Elem() == reflect.TypeFor[tea.Cmd]() {
		for i := range v.Len() {
			pump(a, v.Index(i).Interface().(tea.Cmd))
		}
		return
	}
	if strings.Contains(fmt.Sprintf("%T", msg), "windowSizeMsg") {
		msg = tea.WindowSizeMsg{Width: a.width, Height: a.height}
	}
	if _, ok := msg.(tea.QuitMsg); ok {
		return
	}
	_, cmd := a.Update(msg)
	pump(a, cmd)
}

func keyMsg(s string) tea.KeyPressMsg {
	switch s {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "shift+tab":
		return tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift}
	case "pgdown":
		return tea.KeyPressMsg{Code: tea.KeyPgDown}
	case "ctrl+c":
		return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	}
	return press(s)
}

func hit(a *App, keys ...string) {
	for _, k := range keys {
		feed(a, keyMsg(k))
	}
}

func typeText(a *App, s string) {
	for _, r := range s {
		feed(a, keyMsg(string(r)))
	}
}

// shown is what the terminal displays: the first height rows.
func shown(a *App) string {
	lines := strings.Split(strip(a.View().Content), "\n")
	if len(lines) > a.height {
		lines = lines[:a.height]
	}
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " ")
	}
	return strings.Join(lines, "\n")
}

func startWizard(a *App, s config.Setup) *wizard {
	w := newWizard(a, s)
	a.screen = w
	pump(a, w.init(a))
	return w
}

func focusKey(w *wizard) string { return w.form.GetFocusedField().GetKey() }

// enterUntil presses Enter until the wizard is on the field.
func enterUntil(t *testing.T, a *App, w *wizard, field string) {
	t.Helper()
	for range 40 {
		if a.screen != screen(w) || focusKey(w) == field {
			break
		}
		hit(a, "enter")
	}
	if a.screen != screen(w) || focusKey(w) != field {
		t.Fatalf("never reached %s:\n%s", field, shown(a))
	}
}

// submit presses Enter until the form starts a task, and runs the task.
func submit(t *testing.T, a *App) *task {
	t.Helper()
	for range 15 {
		if tk, ok := a.screen.(*task); ok {
			return finishTask(t, a, tk)
		}
		hit(a, "enter")
	}
	t.Fatalf("no task after the form, on %T:\n%s", a.screen, shown(a))
	return nil
}
