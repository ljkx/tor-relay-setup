package tui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ljkx/tor-relay-setup/internal/config"
	"github.com/ljkx/tor-relay-setup/internal/host"
	"github.com/ljkx/tor-relay-setup/internal/plan"
	"github.com/ljkx/tor-relay-setup/internal/relay"
	"github.com/ljkx/tor-relay-setup/internal/system"
)

// RunSetup opens the full-screen setup wizard.
func RunSetup(opt Options) error {
	prefill := config.Default()
	if opt.Prefill != nil {
		prefill = *opt.Prefill
	}
	a := newApp(opt, nil)
	a.screen = newWizard(a, prefill)
	return run(a)
}

// RunConsole opens the operator console, on opt.Instance when it is set.
func RunConsole(opt Options) error {
	c, err := consoleFor(opt)
	if err != nil {
		return err
	}
	return run(newApp(opt, c))
}

func consoleFor(opt Options) (*console, error) {
	c := newConsole()
	if opt.Instance == "" {
		return c, nil
	}
	inst, err := relay.Named(opt.Instance)
	if err != nil {
		return nil, err
	}
	found, _ := relay.Discover(opt.Host)
	if _, ok := relay.Find(found, inst.Name); !ok {
		names := make([]string, len(found))
		for i, f := range found {
			names[i] = f.Name
		}
		return nil, fmt.Errorf("no relay instance %q on this server (found: %s); set one up with: tor-relay-setup setup --instance %s", inst.Name, joinOr(names, "none"), inst.Name)
	}
	c.inst = inst
	return c, nil
}

// RunSetupPlain asks the wizard questions as plain, screen-reader-friendly
// prompts, then applies with line-by-line output.
func RunSetupPlain(opt Options, in io.Reader, out io.Writer) error {
	facts, err := detect(opt.Host)
	if err != nil {
		return err
	}
	prefill := config.Default()
	if opt.Prefill != nil {
		prefill = *opt.Prefill
	}
	a := newApp(opt, nil)
	a.checks.Facts, a.checks.FactsReady = facts, true
	if len(facts.IPv6) > 0 {
		fmt.Fprintln(out, "Testing this server's IPv6…")
		a.checks.update(checkIPv6()())
	}
	w := newWizard(a, prefill)
	p := newPrompter(in, out)
	if err := p.run(w.pages); err != nil {
		return err
	}
	return RunApplyPlain(opt, w.ans.setup(), facts, false, p.in, out)
}

// RunApplyPlain prints the plan and applies it with plain output. When yes
// is false the operator confirms first.
func RunApplyPlain(opt Options, s config.Setup, facts system.Facts, yes bool, in io.Reader, out io.Writer) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if !facts.Systemd && facts.OSID == "" {
		var err error
		if facts, err = detect(opt.Host); err != nil {
			return err
		}
	}
	steps := plan.Build(s, facts)
	fmt.Fprintf(out, "\nPlanned changes for %s (%s):\n", s.Relay.Nickname, s.Relay.Mode)
	for i, c := range plan.Changes(steps) {
		fmt.Fprintf(out, "  %2d. %s\n", i+1, c)
	}
	cfg := s.RelayConfig(nil)
	if lost := plan.LostSettings(opt.Host, s.Instance(), cfg.Render(program(opt.Version), time.Now())); len(lost) > 0 {
		fmt.Fprintln(out, "\nThese settings of the current torrc are not carried over (a backup of the file is kept):")
		for _, l := range lost {
			fmt.Fprintln(out, "  "+iconWarn+" "+l)
		}
	}
	for _, w := range s.Warnings() {
		fmt.Fprintln(out, "\n"+iconWarn+" "+w)
	}
	if opt.DryRun {
		fmt.Fprintln(out, "\nDry run: commands and file writes are only shown.")
	}
	if !yes {
		fmt.Fprintln(out, "\nApply these changes now?")
		ok, err := newPrompter(in, out).yesNo(false)
		if err != nil && !errors.Is(err, errBack) {
			return err
		}
		if !ok {
			return ErrAborted
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if l := localOf(opt.Host); l != nil {
		l.Observe = func(e host.Event) {
			switch {
			case e.Dry && e.Kind == host.EventCommand:
				fmt.Fprintln(out, "      would run: "+e.Text)
			case e.Dry:
				fmt.Fprintln(out, "      "+e.Text)
			}
		}
	}
	env := plan.NewEnv(opt.Host, facts, s, program(opt.Version))
	lastPct := map[int]int{}
	err := plan.Run(ctx, steps, env, func(e plan.Event) {
		prefix := fmt.Sprintf("[%d/%d]", e.Step+1, len(steps))
		switch e.Kind {
		case plan.StepStarted:
			fmt.Fprintf(out, "%s %s\n", prefix, e.Text)
		case plan.StepProgress:
			if p := int(e.Percent) / 25 * 25; p > lastPct[e.Step] && p < 100 {
				lastPct[e.Step] = p
				fmt.Fprintf(out, "      %3d%% %s\n", p, e.Text)
			}
		case plan.StepNote:
			mark := "·"
			switch e.Level {
			case plan.Success:
				mark = "✓"
			case plan.Warn:
				mark = "!"
			}
			fmt.Fprintf(out, "      %s %s\n", mark, e.Text)
		case plan.StepFinished:
			fmt.Fprintf(out, "      done in %s\n", formatDuration(e.Elapsed))
		case plan.StepFailed:
			fmt.Fprintf(out, "      FAILED: %s\n", e.Text)
		}
	})
	if err != nil {
		return err
	}
	if opt.DryRun {
		fmt.Fprintln(out, "\nDry run complete. Nothing was changed.")
		return nil
	}
	fmt.Fprintln(out, "\nRelay configured. Open the console with: sudo tor-relay-setup")
	if fp := readFingerprint(opt.Host, s.Instance()); fp != "" {
		fmt.Fprintln(out, "Fingerprint:", fp)
	}
	if env.FamilyID != "" {
		fmt.Fprintln(out, "FamilyId:", env.FamilyID)
	}
	if s.IsBridge() {
		fmt.Fprintln(out, "Bridge line: sudo tor-relay-setup status (once tor has started the transport)")
	}
	return nil
}

func detect(h host.Host) (system.Facts, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return system.Detect(ctx, h, os.Getenv)
}

func localOf(h host.Host) *host.Local {
	switch v := h.(type) {
	case *host.Local:
		return v
	case *host.DryRun:
		return v.Local
	}
	return nil
}

// Interactive reports whether stdin and stdout are terminals.
func Interactive() bool {
	for _, f := range []*os.File{os.Stdin, os.Stdout} {
		info, err := f.Stat()
		if err != nil || info.Mode()&os.ModeCharDevice == 0 {
			return false
		}
	}
	return !strings.EqualFold(os.Getenv("TERM"), "dumb")
}
