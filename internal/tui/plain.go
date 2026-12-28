package tui

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"charm.land/huh/v2"
	"charm.land/lipgloss/v2"
)

// question is one wizard question: a huh field on the full screen, a prompt
// on its own lines with --plain. The prompts are not huh's accessible mode,
// which also asks the groups that do not apply, refuses Enter on a suggested
// answer, and loses piped input after the first line.
type question interface {
	// field returns the full-screen field. It accepts any value while back
	// reports true, so that an unfinished answer does not block going back.
	field(back func() bool) huh.Field
	ask(p *prompter) error
}

// questionGroup is a set of questions shown together, or skipped together.
type questionGroup struct {
	questions []question
	hide      func() bool
}

func newGroup(qs ...question) *questionGroup {
	return &questionGroup{questions: qs, hide: func() bool { return false }}
}

func (g *questionGroup) WithHideFunc(hide func() bool) *questionGroup {
	g.hide = hide
	return g
}

func (g *questionGroup) group(back func() bool) *huh.Group {
	fields := make([]huh.Field, len(g.questions))
	for i, q := range g.questions {
		fields[i] = q.field(back)
	}
	return huh.NewGroup(fields...).WithHideFunc(g.hide)
}

// errBack is returned by a prompt when the operator wants the previous one.
var errBack = errors.New("back")

// prompter asks questions line by line.
type prompter struct {
	in  *bufio.Reader
	out io.Writer
}

func newPrompter(in io.Reader, out io.Writer) *prompter {
	return &prompter{in: bufio.NewReader(in), out: out}
}

// run asks every question that applies, in order.
func (p *prompter) run(groups []*questionGroup) error {
	fmt.Fprintln(p.out, "Enter keeps the answer in [brackets], < goes back, - clears an optional answer.")
	for g, q := 0, 0; g < len(groups); {
		if q == len(groups[g].questions) || groups[g].hide() {
			g, q = g+1, 0
			continue
		}
		switch err := groups[g].questions[q].ask(p); {
		case err == nil:
			q++
		case !errors.Is(err, errBack):
			return err
		case q > 0:
			q--
		default:
			for prev := g - 1; prev >= 0; prev-- {
				if !groups[prev].hide() {
					g = prev
					break
				}
			}
		}
	}
	return nil
}

func (p *prompter) heading(title, desc string) {
	fmt.Fprintf(p.out, "\n%s\n", title)
	if desc != "" {
		fmt.Fprintln(p.out, "  "+desc)
	}
}

func (p *prompter) problem(err error) { fmt.Fprintln(p.out, "  "+iconWarn+" "+err.Error()) }

// line reads one answer. Input that ends is not a yes to everything else.
func (p *prompter) line(current string) (string, error) {
	if current != "" {
		fmt.Fprint(p.out, "["+current+"] ")
	}
	fmt.Fprint(p.out, "> ")
	s, err := p.in.ReadString('\n')
	if err != nil && s == "" {
		fmt.Fprintln(p.out, "\nNo more input.")
		return "", ErrAborted
	}
	if s = strings.TrimSpace(s); s == "<" {
		return "", errBack
	}
	return s, nil
}

// yesNo asks for y or n; Enter is current.
func (p *prompter) yesNo(current bool) (bool, error) {
	hint := "y/N"
	if current {
		hint = "Y/n"
	}
	for {
		s, err := p.line(hint)
		if err != nil {
			return false, err
		}
		switch strings.ToLower(s) {
		case "":
			return current, nil
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
		p.problem(errors.New("answer y or n"))
	}
}

// inputQuestion asks for one line of text.
type inputQuestion struct {
	*huh.Input
	title, desc, example string
	limit                int
	value                *string
	check                func(string) error
}

func newInput() *inputQuestion {
	return &inputQuestion{Input: huh.NewInput(), check: func(string) error { return nil }}
}

func (q *inputQuestion) Key(s string) *inputQuestion {
	q.Input.Key(s)
	return q
}

func (q *inputQuestion) Title(s string) *inputQuestion {
	q.title = s
	q.Input.Title(s)
	return q
}

func (q *inputQuestion) Description(s string) *inputQuestion {
	q.desc = s
	q.Input.Description(s)
	return q
}

func (q *inputQuestion) Placeholder(s string) *inputQuestion {
	q.example = s
	q.Input.Placeholder(s)
	return q
}

func (q *inputQuestion) CharLimit(n int) *inputQuestion {
	q.limit = n
	q.Input.CharLimit(n)
	return q
}

func (q *inputQuestion) Value(v *string) *inputQuestion {
	q.value = v
	q.Input.Value(v)
	return q
}

func (q *inputQuestion) Validate(check func(string) error) *inputQuestion {
	q.check = check
	return q
}

func (q *inputQuestion) field(back func() bool) huh.Field {
	return q.Input.Validate(func(s string) error {
		if back() {
			return nil
		}
		return q.check(s)
	})
}

func (q *inputQuestion) ask(p *prompter) error {
	p.heading(q.title, q.desc)
	current := strings.TrimSpace(*q.value)
	if current == "" && q.example != "" {
		fmt.Fprintln(p.out, "  e.g. "+q.example)
	}
	for {
		s, err := p.line(current)
		if err != nil {
			return err
		}
		switch s {
		case "":
			s = current
		case "-":
			s = ""
		}
		if q.limit > 0 && utf8.RuneCountInString(s) > q.limit {
			p.problem(fmt.Errorf("at most %d characters", q.limit))
			continue
		}
		// Some checks look at the other answers with this one in place.
		*q.value = s
		if err := q.check(s); err != nil {
			*q.value = current
			p.problem(err)
			continue
		}
		return nil
	}
}

// selectQuestion asks for one of several options.
type selectQuestion struct {
	*huh.Select[string]
	title, desc string
	options     []huh.Option[string]
	value       *string
}

func newSelect() *selectQuestion { return &selectQuestion{Select: huh.NewSelect[string]()} }

func (q *selectQuestion) Key(s string) *selectQuestion {
	q.Select.Key(s)
	return q
}

func (q *selectQuestion) Title(s string) *selectQuestion {
	q.title = s
	q.Select.Title(s)
	return q
}

func (q *selectQuestion) Description(s string) *selectQuestion {
	q.desc = s
	q.Select.Description(s)
	return q
}

func (q *selectQuestion) Options(options ...huh.Option[string]) *selectQuestion {
	q.options = options
	q.Select.Options(options...)
	return q
}

func (q *selectQuestion) Value(v *string) *selectQuestion {
	q.value = v
	q.Select.Value(v)
	return q
}

func (q *selectQuestion) field(func() bool) huh.Field { return q.Select }

func (q *selectQuestion) ask(p *prompter) error {
	p.heading(q.title, q.desc)
	current := 1
	for i, o := range q.options {
		fmt.Fprintf(p.out, "  %d. %s\n", i+1, o.Key)
		if o.Value == *q.value {
			current = i + 1
		}
	}
	for {
		s, err := p.line(itoa(current))
		if err != nil {
			return err
		}
		n := atoi(s)
		if s == "" {
			n = current
		}
		if n < 1 || n > len(q.options) {
			p.problem(fmt.Errorf("a number from 1 to %d", len(q.options)))
			continue
		}
		*q.value = q.options[n-1].Value
		return nil
	}
}

// confirmQuestion asks yes or no.
type confirmQuestion struct {
	*huh.Confirm
	title, desc string
	value       *bool
	check       func(bool) error
}

func newYesNo() *confirmQuestion {
	return &confirmQuestion{Confirm: newConfirm(), check: func(bool) error { return nil }}
}

func (q *confirmQuestion) Key(s string) *confirmQuestion {
	q.Confirm.Key(s)
	return q
}

func (q *confirmQuestion) Title(s string) *confirmQuestion {
	q.title = s
	q.Confirm.Title(s)
	return q
}

func (q *confirmQuestion) Description(s string) *confirmQuestion {
	q.desc = s
	q.Confirm.Description(s)
	return q
}

func (q *confirmQuestion) Affirmative(s string) *confirmQuestion {
	q.Confirm.Affirmative(s)
	return q
}

func (q *confirmQuestion) Negative(s string) *confirmQuestion {
	q.Confirm.Negative(s)
	return q
}

func (q *confirmQuestion) Value(v *bool) *confirmQuestion {
	q.value = v
	q.Confirm.Value(v)
	return q
}

func (q *confirmQuestion) Validate(check func(bool) error) *confirmQuestion {
	q.check = check
	return q
}

func (q *confirmQuestion) field(back func() bool) huh.Field {
	return q.Confirm.Validate(func(v bool) error {
		if back() {
			return nil
		}
		return q.check(v)
	})
}

func (q *confirmQuestion) ask(p *prompter) error {
	p.heading(q.title, q.desc)
	for {
		v, err := p.yesNo(*q.value)
		if err != nil {
			return err
		}
		if err := q.check(v); err != nil {
			p.problem(err)
			continue
		}
		*q.value = v
		return nil
	}
}

// textQuestion asks for several lines.
type textQuestion struct {
	*huh.Text
	title, desc string
	value       *string
	check       func(string) error
}

func newText() *textQuestion {
	return &textQuestion{Text: huh.NewText(), check: func(string) error { return nil }}
}

func (q *textQuestion) Key(s string) *textQuestion {
	q.Text.Key(s)
	return q
}

func (q *textQuestion) Title(s string) *textQuestion {
	q.title = s
	q.Text.Title(s)
	return q
}

func (q *textQuestion) Description(s string) *textQuestion {
	q.desc = s
	q.Text.Description(s)
	return q
}

func (q *textQuestion) Lines(n int) *textQuestion {
	q.Text.Lines(n)
	return q
}

func (q *textQuestion) Value(v *string) *textQuestion {
	q.value = v
	q.Text.Value(v)
	return q
}

func (q *textQuestion) Validate(check func(string) error) *textQuestion {
	q.check = check
	return q
}

func (q *textQuestion) field(back func() bool) huh.Field {
	return q.Text.Validate(func(s string) error {
		if back() {
			return nil
		}
		return q.check(s)
	})
}

func (q *textQuestion) ask(p *prompter) error {
	p.heading(q.title, q.desc)
	current := strings.TrimSpace(*q.value)
	for {
		if current != "" {
			fmt.Fprintln(p.out, "  Now:\n"+indentLines(current, "    "))
		}
		fmt.Fprintln(p.out, "  One line at a time; an empty line ends the list, and right away keeps it as it is.")
		var lines []string
		for {
			s, err := p.line("")
			if err != nil {
				return err
			}
			if s == "" {
				break
			}
			lines = append(lines, s)
		}
		text := strings.Join(lines, "\n")
		if len(lines) == 0 {
			text = current
		}
		if err := q.check(text); err != nil {
			p.problem(err)
			continue
		}
		*q.value = text
		return nil
	}
}

// noteQuestion shows text and asks nothing.
type noteQuestion struct {
	*huh.Note
	title string
	text  func() string
}

// newNote shows text(), kept up to date with the answers in bindings.
func newNote(title string, text func() string, bindings any) *noteQuestion {
	return &noteQuestion{Note: huh.NewNote().Title(title).DescriptionFunc(text, bindings), title: title, text: text}
}

func (q *noteQuestion) field(func() bool) huh.Field { return q.Note }

func (q *noteQuestion) ask(p *prompter) error {
	fmt.Fprintf(p.out, "\n%s:\n%s\n", q.title, indentLines(q.text(), "  "))
	return nil
}

// newConfirm is a yes/no field with left-aligned buttons.
func newConfirm() *huh.Confirm {
	return huh.NewConfirm().WithButtonAlignment(lipgloss.Left)
}
