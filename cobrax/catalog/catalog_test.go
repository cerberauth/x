package catalog

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	algNone = harnessx.Finding{
		ID: "jwt-alg-none", Name: "JWT Alg None", Description: "Accepts unsigned tokens.",
		CVSSScore: 9.3, CVSSVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
		CWEID: "CWE-345", OWASP: "API2:2023", Tags: []string{"jwt"},
		Link: "https://www.cerberauth.com/docs/jwt-alg-none/",
	}
	notVerified = harnessx.Finding{
		ID: "jwt-not-verified", Name: "JWT Not Verified", CVSSScore: 9.3, CWEID: "CWE-345",
		Implies: []harnessx.FindingID{"jwt-alg-none"}, Tags: []string{"jwt"},
	}
	hsts   = harnessx.Finding{ID: "hsts-missing", Name: "HSTS Missing", CVSSScore: 2.1, CWEID: "CWE-319", Tags: []string{"headers"}}
	orphan = harnessx.Finding{ID: "orphan", Name: "Orphan", CWEID: "CWE-1"}
)

func noop(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
	return harnessx.Result{}, nil
}

func testCatalog() Catalog {
	checks := []harnessx.Check{
		{ID: "jwt.baseline", Name: "Baseline", Internal: true},
		{ID: "jwt.not_verified", Name: "Not Verified", DependsOn: []harnessx.CheckID{"jwt.baseline"}, Findings: []harnessx.Finding{notVerified}, Cost: harnessx.Cost{Requests: 1, Weight: harnessx.WeightLight}},
		{ID: "jwt.alg_none", Name: "Alg None", DependsOn: []harnessx.CheckID{"jwt.baseline"}, Findings: []harnessx.Finding{algNone}, Tags: []string{"jwt"}},
		{ID: "headers.hsts", Name: "HSTS", Findings: []harnessx.Finding{hsts}, Intrusive: true},
		{ID: "discover", Name: "Discover"},
	}
	for i := range checks {
		checks[i].Run = noop
	}
	return New("tool", harnessx.New(harnessx.WithChecks(checks...)), orphan, algNone)
}

func TestNew(t *testing.T) {
	cat := testCatalog()

	require.Len(t, cat.Findings, 4)
	assert.Equal(t, []string{"hsts-missing", "jwt-alg-none", "jwt-not-verified", "orphan"}, ids(cat.Findings))

	fi, ok := cat.Finding("jwt-alg-none")
	require.True(t, ok)
	assert.Equal(t, "critical", fi.Severity)
	assert.Equal(t, []string{"jwt.alg_none"}, fi.Checks)
	assert.Equal(t, []string{"jwt-not-verified"}, fi.ImpliedBy)

	o, _ := cat.Finding("orphan")
	assert.Equal(t, "info", o.Severity)
	assert.Empty(t, o.Checks)

	base, ok := cat.Check("jwt.baseline")
	require.True(t, ok)
	assert.Equal(t, []string{"jwt.alg_none", "jwt.not_verified"}, base.DependedBy)
	assert.True(t, base.Reconnaissance())
	assert.Empty(t, base.Severity)

	h, _ := cat.Check("headers.hsts")
	assert.Equal(t, "low", h.Severity)
	assert.Equal(t, 2.1, h.CVSSScore)
}

func ids[T interface{ Check | Finding }](items []T) []string {
	var out []string
	for _, it := range items {
		switch v := any(it).(type) {
		case Check:
			out = append(out, v.ID)
		case Finding:
			out = append(out, v.ID)
		}
	}
	return out
}

func TestFilter(t *testing.T) {
	cat := testCatalog()

	assert.Equal(t, []string{"jwt-alg-none", "jwt-not-verified"}, ids(cat.FilterFindings(Filter{CWE: "345"})))
	assert.Equal(t, []string{"hsts-missing"}, ids(cat.FilterFindings(Filter{Tag: "HEADERS"})))
	assert.Equal(t, []string{"jwt-alg-none"}, ids(cat.FilterFindings(Filter{Query: "unsigned"})))
	assert.Equal(t, []string{"jwt-alg-none", "jwt-not-verified"}, ids(cat.FilterFindings(Filter{MinCVSS: 9})))
	assert.Equal(t, []string{"jwt-alg-none"}, ids(cat.FilterFindings(Filter{OWASP: "api2:2023"})))

	assert.Equal(t, []string{"discover", "headers.hsts", "jwt.alg_none", "jwt.not_verified"}, ids(cat.FilterChecks(Filter{})))
	assert.Contains(t, ids(cat.FilterChecks(Filter{Internal: true})), "jwt.baseline")
	assert.Equal(t, []string{"jwt.alg_none", "jwt.not_verified"}, ids(cat.FilterChecks(Filter{Severity: "critical"})))
	assert.Equal(t, []string{"jwt.alg_none"}, ids(cat.FilterChecks(Filter{Query: "jwt-alg"})))
}

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := NewCommand(testCatalog())
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetIn(strings.NewReader(""))
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestCommandOverview(t *testing.T) {
	out, err := run(t)
	require.NoError(t, err)
	assert.Contains(t, out, "Findings (4)")
	assert.Contains(t, out, "Checks (4)")
	assert.NotContains(t, out, "jwt.baseline")
}

func TestCommandFindings(t *testing.T) {
	out, err := run(t, "findings", "--min-cvss", "9")
	require.NoError(t, err)
	assert.Contains(t, out, "jwt-alg-none")
	assert.NotContains(t, out, "hsts-missing")

	out, err = run(t, "findings", "--cwe", "CWE-999", "--json")
	require.NoError(t, err)
	assert.Equal(t, "[]\n", out)
}

func TestCommandChecksJSON(t *testing.T) {
	out, err := run(t, "checks", "--all", "--json")
	require.NoError(t, err)
	var checks []Check
	require.NoError(t, json.Unmarshal([]byte(out), &checks))
	assert.Len(t, checks, 5)
}

func TestCommandShow(t *testing.T) {
	out, err := run(t, "show", "jwt-alg-none")
	require.NoError(t, err)
	assert.Contains(t, out, "JWT Alg None")
	assert.Contains(t, out, "CRITICAL (CVSS 9.3)")
	assert.Contains(t, out, "jwt.alg_none  Alg None")
	assert.Contains(t, out, "Implied by")
	assert.Contains(t, out, "https://www.cerberauth.com/docs/jwt-alg-none/")

	out, err = run(t, "show", "jwt.not_verified")
	require.NoError(t, err)
	assert.Contains(t, out, "light, ~1 request per run")
	assert.Contains(t, out, "jwt.baseline  Baseline")

	out, err = run(t, "show", "headers.hsts", "--json")
	require.NoError(t, err)
	var v struct{ Check Check }
	require.NoError(t, json.Unmarshal([]byte(out), &v))
	assert.True(t, v.Check.Intrusive)

	_, err = run(t, "show", "nope")
	assert.ErrorContains(t, err, `no check or finding "nope"`)
}

func press(b *browser, keys ...string) {
	for _, k := range keys {
		var msg tea.KeyPressMsg
		switch k {
		case "tab":
			msg = tea.KeyPressMsg{Code: tea.KeyTab}
		case "enter":
			msg = tea.KeyPressMsg{Code: tea.KeyEnter}
		case "esc":
			msg = tea.KeyPressMsg{Code: tea.KeyEscape}
		default:
			msg = tea.KeyPressMsg{Code: rune(k[0]), Text: k}
		}
		b.Update(msg)
	}
}

func TestBrowser(t *testing.T) {
	b := newBrowser(testCatalog())
	b.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	assert.Equal(t, Ref{Kind: kindFinding, ID: "hsts-missing"}, b.shown)
	assert.Contains(t, b.View().Content, "HSTS Missing")

	press(b, "tab")
	assert.Equal(t, Ref{Kind: kindCheck, ID: "discover"}, b.shown)

	press(b, "j", "j")
	assert.Equal(t, Ref{Kind: kindCheck, ID: "jwt.alg_none"}, b.shown)

	press(b, "enter", "1")
	assert.Equal(t, Ref{Kind: kindFinding, ID: "jwt-alg-none"}, b.shown)
	assert.Equal(t, tabFindings, b.tab)

	press(b, "1")
	assert.Equal(t, Ref{Kind: kindCheck, ID: "jwt.alg_none"}, b.shown)

	press(b, "b", "b")
	assert.Equal(t, Ref{Kind: kindCheck, ID: "jwt.alg_none"}, b.shown)
	assert.Empty(t, b.history)
}

func TestBrowserFilterKeepsKeys(t *testing.T) {
	b := newBrowser(testCatalog())
	b.Update(tea.WindowSizeMsg{Width: 60, Height: 30})
	press(b, "/", "q", "b")
	assert.True(t, b.list().SettingFilter())
	assert.Empty(t, b.history)
}

func TestFindingsFromCatalog(t *testing.T) {
	defs, err := checkdef.NewCatalog(checkdef.FindingDef{ID: "a", Name: "A", CWEID: "CWE-1"})
	require.NoError(t, err)
	cat := New("tool", harnessx.New(), Findings(defs)...)
	require.Len(t, cat.Findings, 1)
	assert.Equal(t, "a", cat.Findings[0].ID)
}
