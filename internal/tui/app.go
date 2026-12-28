package tui

import (
	"context"
	"errors"
	"strings"
	"time"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/ljkx/tor-relay-setup/internal/config"
	"github.com/ljkx/tor-relay-setup/internal/host"
	"github.com/ljkx/tor-relay-setup/internal/onionoo"
	"github.com/ljkx/tor-relay-setup/internal/update"
)

// Options configures a TUI session.
type Options struct {
	Host    host.Host
	Version string // e.g. "v3.0.0"
	DryRun  bool
	// Prefill seeds the wizard (from --config or the current torrc).
	Prefill *config.Setup
	// ConfigPath is where "save config" writes; default ./relay.toml.
	ConfigPath string
	// Onionoo is the Tor Metrics client; the zero value uses the public API.
	Onionoo onionoo.Client
	// UpdateCheck shows a header hint when a newer release exists.
	UpdateCheck bool
	// Instance preselects a tor instance in the console ("" = the default,
	// or the first relay found).
	Instance string
	// NoChecks skips the background checks of this machine (the fleet
	// dashboard looks at other servers).
	NoChecks bool
}

// stateDir holds the cached update check (and the setup state).
const stateDir = "/var/lib/tor-relay-setup"

type updateMsg string

// checkUpdate looks up the newest release in the background, at most once
// a day; failures are silent.
func checkUpdate() tea.Msg {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	latest, _ := update.CheckCached(ctx, stateDir, 24*time.Hour)
	return updateMsg(latest)
}

// newerRelease returns latest when it is newer than this build. Builds
// without a release version (dev, snapshots) never show the hint.
func newerRelease(current, latest string) string {
	if cmp, ok := update.Compare(current, latest); ok && cmp < 0 {
		return latest
	}
	return ""
}

// ErrAborted is returned when the operator quits before finishing.
var ErrAborted = errors.New("aborted")

// screen is one full-window view of the app.
type screen interface {
	update(a *App, msg tea.Msg) (screen, tea.Cmd)
	view(a *App) string
	// keys returns the footer key hints.
	keys(a *App) []string
}

// interruptible is a screen that runs work ctrl+c should cancel.
type interruptible interface {
	// interrupt cancels the work; it reports false when none is running.
	interrupt() bool
}

// scroller marks screens with a list or viewport of their own.
type scroller interface{ scrolls() }

// App is the root Bubble Tea model.
type App struct {
	opt    Options
	theme  Theme
	width  int
	height int
	checks Checks
	spin   spinner.Model
	screen screen
	err    error
	done   bool
	toast  string
	latest string // a newer release, when the update check found one
	scroll int    // first visible line of a screen taller than the window
	// stopping is set by ctrl+c while work runs: the app quits once the work
	// has stopped.
	stopping bool
	// console and fleet, once started, keep receiving their background
	// updates while another view is on screen.
	console *console
	fleet   *fleetView
}

func newApp(opt Options, first screen) *App {
	sp := spinner.New(spinner.WithSpinner(spinner.MiniDot))
	a := &App{opt: opt, theme: NewTheme(true), width: 100, height: 30, spin: sp, screen: first}
	a.spin.Style = lipgloss.NewStyle().Foreground(a.theme.Accent)
	return a
}

// Init starts background work: terminal colours, the spinner, and probes.
func (a *App) Init() tea.Cmd {
	cmds := []tea.Cmd{tea.RequestBackgroundColor, a.spin.Tick}
	if !a.opt.NoChecks {
		cmds = append(cmds, detectFacts(a.opt.Host))
	}
	if a.opt.UpdateCheck {
		cmds = append(cmds, checkUpdate)
	}
	if s, ok := a.screen.(interface{ init(*App) tea.Cmd }); ok {
		cmds = append(cmds, s.init(a))
	}
	return tea.Batch(cmds...)
}

// Update routes messages to the shared state and the active screen.
func (a *App) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		a.width, a.height = msg.Width, msg.Height
	case tea.BackgroundColorMsg:
		a.theme = NewTheme(msg.IsDark())
		a.spin.Style = lipgloss.NewStyle().Foreground(a.theme.Accent)
	case spinner.TickMsg:
		var cmd tea.Cmd
		a.spin, cmd = a.spin.Update(msg)
		cmds = append(cmds, cmd)
	case tea.KeyPressMsg:
		if msg.String() == "ctrl+c" {
			if s, ok := a.screen.(interruptible); ok && !a.stopping && s.interrupt() {
				a.stopping = true
				a.toast = "Stopping once the current command is done. Press ctrl+c again to quit now."
				return a, nil
			}
			a.err = ErrAborted
			return a, tea.Quit
		}
		if a.page(msg.String()) {
			return a, nil
		}
		a.scroll = 0
		if !a.stopping {
			a.toast = ""
		}
	case quitMsg:
		a.err, a.done = msg.err, true
		return a, tea.Quit
	case updateMsg:
		a.latest = newerRelease(a.opt.Version, string(msg))
		return a, nil
	case toastMsg:
		a.toast = string(msg)
	}
	if changed, cmd := a.checks.update(msg); changed {
		cmds = append(cmds, cmd)
	}
	if c := a.console; c != nil && a.screen != screen(c) {
		if cmd, ok := c.background(a, msg); ok {
			return a, tea.Batch(append(cmds, cmd)...)
		}
	}
	if f := a.fleet; f != nil && a.screen != screen(f) {
		if cmd, ok := f.background(a, msg); ok {
			return a, tea.Batch(append(cmds, cmd)...)
		}
	}
	next, cmd := a.screen.update(a, msg)
	if next != a.screen {
		a.scroll = 0
	}
	a.screen = next
	switch msg.(type) {
	case taskDoneMsg, applyDoneMsg:
		if a.stopping {
			a.err = ErrAborted
			return a, tea.Quit
		}
	}
	cmds = append(cmds, cmd)
	return a, tea.Batch(cmds...)
}

// page handles pgup and pgdown on a screen that is taller than the window.
func (a *App) page(key string) bool {
	if _, own := a.screen.(scroller); own || (key != "pgup" && key != "pgdown") {
		return false
	}
	hidden := max(lipgloss.Height(a.screen.view(a))-a.bodyHeight(), 0)
	step := a.bodyHeight() - 2
	if key == "pgup" {
		step = -step
	}
	a.scroll = clamp(min(a.scroll, hidden)+step, 0, hidden)
	return true
}

// View draws header, screen, and footer.
func (a *App) View() tea.View {
	t := a.theme
	right := a.checks.Facts.Hostname
	if s, ok := a.screen.(interface{ headerRight() string }); ok {
		right = s.headerRight()
	}
	badge, news := "", ""
	if a.opt.DryRun {
		badge = t.Badge.Render("DRY RUN")
	}
	if a.latest != "" {
		news = t.WarnText.Render("↑ " + a.latest + " available · tor-relay-setup self-update")
	}
	// On a narrow terminal the dry-run badge is the last to go.
	top := header(t, a.width, a.opt.Version, joinSet("  ", news, badge, right), joinSet("  ", badge, right), badge)
	bodyHeight := a.bodyHeight()
	body, keys := a.screen.view(a), a.screen.keys(a)
	if _, own := a.screen.(scroller); !own {
		if rows := strings.Split(body, "\n"); len(rows) > bodyHeight {
			first := clamp(a.scroll, 0, len(rows)-bodyHeight)
			body = strings.Join(rows[first:first+bodyHeight], "\n")
			keys = append([]string{"pgup/pgdn", "scroll"}, keys...)
		}
	}
	footer := keyHelp(t, keys...)
	if a.toast != "" {
		footer = " " + t.InfoText.Render(a.toast)
	}
	body = lipgloss.NewStyle().Height(bodyHeight).MaxHeight(bodyHeight).Render(body)
	v := tea.NewView(strings.Join([]string{top, rule(t, a.width), body, footer}, "\n"))
	v.AltScreen = true
	v.WindowTitle = "tor-relay-setup"
	return v
}

// bodyHeight is the room between the header and the footer.
func (a *App) bodyHeight() int { return max(a.height-3, 5) }

// contentWidth is the usable width inside the window margins.
func (a *App) contentWidth() int { return clamp(a.width-2, 40, 160) }

type quitMsg struct{ err error }

type toastMsg string

func quit(err error) tea.Cmd { return func() tea.Msg { return quitMsg{err: err} } }

func toast(s string) tea.Cmd { return func() tea.Msg { return toastMsg(s) } }

// run starts the program and returns the screen-level error.
func run(a *App) error {
	final, err := tea.NewProgram(a).Run()
	if err != nil {
		return err
	}
	if fa, ok := final.(*App); ok {
		return fa.err
	}
	return nil
}
