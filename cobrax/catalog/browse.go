package catalog

import (
	"fmt"
	"image/color"
	"strings"

	"charm.land/bubbles/v2/list"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// Browse opens the interactive browser of cat on the terminal.
func Browse(cat Catalog) error {
	_, err := tea.NewProgram(newBrowser(cat)).Run()
	return err
}

const (
	tabFindings = iota
	tabChecks
)

const narrowWidth = 90

type item struct {
	ref    Ref
	title  string
	desc   string
	filter string
}

func (i item) Title() string       { return i.title }
func (i item) Description() string { return i.desc }
func (i item) FilterValue() string { return i.filter }

type browser struct {
	cat     Catalog
	tab     int
	lists   [2]list.Model
	detail  viewport.Model
	focus   bool
	shown   Ref
	refs    []Ref
	history []Ref
	width   int
	height  int
	isDark  bool
}

func newBrowser(cat Catalog) *browser {
	b := &browser{cat: cat, isDark: true, detail: viewport.New()}
	var findings, checks []list.Item
	for _, f := range cat.Findings {
		findings = append(findings, item{
			ref:    Ref{Kind: kindFinding, ID: f.ID},
			title:  f.Name,
			desc:   fmt.Sprintf("%-8s %4.1f  %s", strings.ToUpper(f.Severity), f.CVSSScore, f.ID),
			filter: strings.Join(append([]string{f.ID, f.Name, f.Severity, f.CWEID, f.CAPECID, f.OWASP}, f.Tags...), " "),
		})
	}
	for _, c := range cat.FilterChecks(Filter{}) {
		sev := "recon"
		if !c.Reconnaissance() {
			sev = strings.ToUpper(c.Severity)
		}
		checks = append(checks, item{
			ref:    Ref{Kind: kindCheck, ID: c.ID},
			title:  c.Name,
			desc:   fmt.Sprintf("%-8s %s", sev, c.ID),
			filter: strings.Join(append(append([]string{c.ID, c.Name}, c.Tags...), c.Findings...), " "),
		})
	}
	titles := [2]string{fmt.Sprintf("Findings (%d)", len(findings)), fmt.Sprintf("Checks (%d)", len(checks))}
	for i, items := range [2][]list.Item{findings, checks} {
		l := list.New(items, list.NewDefaultDelegate(), 0, 0)
		l.Title = titles[i]
		l.SetShowHelp(false)
		l.DisableQuitKeybindings()
		b.lists[i] = l
	}
	b.applyStyles()
	b.syncDetail()
	return b
}

func (b *browser) Init() tea.Cmd {
	return tea.RequestBackgroundColor
}

func (b *browser) applyStyles() {
	d := list.NewDefaultDelegate()
	d.Styles = list.NewDefaultItemStyles(b.isDark)
	for i := range b.lists {
		b.lists[i].Styles = list.DefaultStyles(b.isDark)
		b.lists[i].SetDelegate(d)
	}
	b.shown = Ref{}
}

func (b *browser) list() *list.Model { return &b.lists[b.tab] }

func (b *browser) narrow() bool { return b.width < narrowWidth }

func (b *browser) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	switch msg := msg.(type) {
	case tea.BackgroundColorMsg:
		b.isDark = msg.IsDark()
		b.applyStyles()
	case tea.WindowSizeMsg:
		b.width, b.height = msg.Width, msg.Height
		b.layout()
	case tea.KeyPressMsg:
		if c, handled := b.handleKey(msg); handled {
			b.syncDetail()
			return b, c
		}
		if b.focus {
			b.detail, cmd = b.detail.Update(msg)
		} else {
			*b.list(), cmd = b.list().Update(msg)
		}
	default:
		*b.list(), cmd = b.list().Update(msg)
	}
	b.syncDetail()
	return b, cmd
}

func (b *browser) handleKey(msg tea.KeyPressMsg) (tea.Cmd, bool) {
	key := msg.String()
	if key == "ctrl+c" {
		return tea.Quit, true
	}
	if !b.focus && b.list().SettingFilter() {
		return nil, false
	}
	switch key {
	case "q":
		return tea.Quit, true
	case "tab", "shift+tab":
		b.tab = 1 - b.tab
		b.focus = false
		return nil, true
	case "enter", "right", "l":
		return nil, b.setFocus(true)
	case "esc", "left", "h":
		return b.leave(key)
	case "b", "backspace":
		return nil, b.back()
	}
	return nil, b.follow(key)
}

func (b *browser) leave(key string) (tea.Cmd, bool) {
	if b.setFocus(false) {
		return nil, true
	}
	if key == "esc" && b.list().FilterState() == list.Unfiltered {
		return tea.Quit, true
	}
	return nil, false
}

func (b *browser) setFocus(detail bool) bool {
	if b.focus == detail {
		return false
	}
	b.focus = detail
	return true
}

func (b *browser) back() bool {
	n := len(b.history)
	if n == 0 {
		return false
	}
	ref := b.history[n-1]
	b.history = b.history[:n-1]
	b.goTo(ref)
	return true
}

func (b *browser) follow(key string) bool {
	if len(key) != 1 || key[0] < '1' || key[0] > '9' {
		return false
	}
	if n := int(key[0] - '1'); n < len(b.refs) {
		b.history = append(b.history, b.shown)
		b.goTo(b.refs[n])
	}
	return true
}

func (b *browser) goTo(ref Ref) {
	b.tab = tabFindings
	if ref.Kind == kindCheck {
		b.tab = tabChecks
	}
	l := b.list()
	l.ResetFilter()
	for i, it := range l.Items() {
		if it.(item).ref == ref {
			l.Select(i)
			break
		}
	}
	b.focus = true
	b.shown = Ref{}
}

func (b *browser) listWidth() int {
	if b.narrow() {
		return b.width
	}
	return max(32, b.width*2/5)
}

func (b *browser) layout() {
	h := max(1, b.height-2)
	for i := range b.lists {
		b.lists[i].SetSize(b.listWidth(), h)
	}
	w := b.width
	if !b.narrow() {
		w = b.width - b.listWidth() - 3
	}
	b.detail.SetWidth(max(10, w))
	b.detail.SetHeight(h)
	b.shown = Ref{}
}

func (b *browser) syncDetail() {
	sel, ok := b.list().SelectedItem().(item)
	if !ok {
		b.refs = nil
		b.shown = Ref{}
		b.detail.SetContent("No entry matches the filter.")
		return
	}
	if sel.ref == b.shown {
		return
	}
	st := b.styler()
	var text string
	if sel.ref.Kind == kindCheck {
		chk, _ := b.cat.Check(sel.ref.ID)
		text, b.refs = b.cat.renderCheck(chk, st)
	} else {
		fi, _ := b.cat.Finding(sel.ref.ID)
		text, b.refs = b.cat.renderFinding(fi, st)
	}
	b.shown = sel.ref
	b.detail.SetContent(lipgloss.NewStyle().Width(max(10, b.detail.Width())).Render(text))
	b.detail.GotoTop()
}

func (b *browser) styler() styler {
	ld := lipgloss.LightDark(b.isDark)
	accent := ld(lipgloss.Color("#5A56E0"), lipgloss.Color("#7D79F6"))
	muted := ld(lipgloss.Color("#666666"), lipgloss.Color("#9A9A9A"))
	return styler{
		title:   render(lipgloss.NewStyle().Bold(true).Foreground(accent)),
		heading: render(lipgloss.NewStyle().Bold(true).Underline(true)),
		label:   render(lipgloss.NewStyle().Foreground(muted)),
		sev: func(s string) string {
			return lipgloss.NewStyle().Bold(true).Foreground(severityColor(s)).Render(strings.ToUpper(s))
		},
		ref: func(n int, s string) string {
			if n > 9 {
				return "    " + s
			}
			return lipgloss.NewStyle().Foreground(accent).Render(fmt.Sprintf("[%d]", n)) + " " + s
		},
	}
}

func render(s lipgloss.Style) func(string) string {
	return func(v string) string { return s.Render(v) }
}

func severityColor(s string) color.Color {
	switch s {
	case "critical":
		return lipgloss.Color("#D7263D")
	case "high":
		return lipgloss.Color("#F46036")
	case "medium":
		return lipgloss.Color("#E2B714")
	case "low":
		return lipgloss.Color("#2E86AB")
	default:
		return lipgloss.Color("#8A8A8A")
	}
}

func (b *browser) View() tea.View {
	if b.width == 0 {
		return tea.NewView("")
	}
	var body string
	switch {
	case b.narrow() && b.focus:
		body = b.detail.View()
	case b.narrow():
		body = b.list().View()
	default:
		border := lipgloss.NewStyle().BorderStyle(lipgloss.NormalBorder()).BorderLeft(true).PaddingLeft(1)
		if b.focus {
			border = border.BorderForeground(lipgloss.Color("#7D79F6"))
		}
		body = lipgloss.JoinHorizontal(lipgloss.Top, b.list().View(), " ", border.Render(b.detail.View()))
	}
	v := tea.NewView(lipgloss.JoinVertical(lipgloss.Left, b.header(), body, b.footer()))
	v.AltScreen = true
	return v
}

func (b *browser) header() string {
	tabs := []string{"Findings", "Checks"}
	active := lipgloss.NewStyle().Bold(true).Reverse(true).Padding(0, 1)
	inactive := lipgloss.NewStyle().Padding(0, 1)
	var parts []string
	for i, t := range tabs {
		if i == b.tab {
			parts = append(parts, active.Render(t))
		} else {
			parts = append(parts, inactive.Render(t))
		}
	}
	return lipgloss.NewStyle().Bold(true).Render(b.cat.Tool+" catalog") + "  " + strings.Join(parts, " ")
}

func (b *browser) footer() string {
	keys := "tab switch · / filter · enter details · q quit"
	if b.focus {
		keys = "↑/↓ scroll · 1-9 follow link · b back · esc list · tab switch · q quit"
	}
	return lipgloss.NewStyle().Faint(true).Render(keys)
}
