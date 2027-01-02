// Package catalog describes the checks and findings of a harnessx tool for
// offline help, and serves them as a "catalog" cobra command with an
// interactive terminal browser.
package catalog

import (
	"slices"
	"sort"
	"strings"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/harnessx/checkdef"
	"github.com/cerberauth/reportx/score"
)

// Check is the description of a harnessx check.
type Check struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	DependsOn   []string `json:"depends_on,omitempty"`
	Findings    []string `json:"findings,omitempty"`
	Confidence  string   `json:"confidence,omitempty"`
	Requests    int      `json:"requests,omitempty"`
	Weight      string   `json:"weight,omitempty"`
	Intrusive   bool     `json:"intrusive,omitempty"`
	Internal    bool     `json:"internal,omitempty"`
	Severity    string   `json:"severity,omitempty"`
	CVSSScore   float64  `json:"cvss_score,omitempty"`
	DependedBy  []string `json:"depended_by,omitempty"`
}

// Finding is the description of a harnessx finding type.
type Finding struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Link        string   `json:"link,omitempty"`
	Severity    string   `json:"severity"`
	CVSSScore   float64  `json:"cvss_score"`
	CVSSVector  string   `json:"cvss_vector,omitempty"`
	CWEID       string   `json:"cwe_id,omitempty"`
	CAPECID     string   `json:"capec_id,omitempty"`
	OWASP       string   `json:"owasp,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Implies     []string `json:"implies,omitempty"`
	ImpliedBy   []string `json:"implied_by,omitempty"`
	Checks      []string `json:"checks,omitempty"`
}

// Reconnaissance reports whether c reports no finding.
func (c Check) Reconnaissance() bool { return len(c.Findings) == 0 }

// Catalog is the set of checks and findings of a tool.
type Catalog struct {
	Tool     string    `json:"tool"`
	Checks   []Check   `json:"checks"`
	Findings []Finding `json:"findings"`
}

// New builds the catalog of tool from the checks registered on engine.
// Findings lists finding types no check declares that should be described too.
func New(tool string, engine *harnessx.Engine, findings ...harnessx.Finding) Catalog {
	return fromChecks(tool, engine.Checks(), findings...)
}

func fromChecks(tool string, checks []harnessx.Check, findings ...harnessx.Finding) Catalog {
	b := builder{findings: map[string]*Finding{}, dependedBy: map[string][]string{}}
	cat := Catalog{Tool: tool}
	for _, c := range checks {
		cat.Checks = append(cat.Checks, b.check(c))
	}
	for _, f := range findings {
		b.finding(f)
	}
	for i := range cat.Checks {
		cat.Checks[i].DependedBy = sortedUnique(b.dependedBy[cat.Checks[i].ID])
	}
	cat.Findings = b.linkFindings()
	sort.Slice(cat.Checks, func(i, j int) bool { return cat.Checks[i].ID < cat.Checks[j].ID })
	return cat
}

type builder struct {
	findings   map[string]*Finding
	dependedBy map[string][]string
}

func (b *builder) finding(f harnessx.Finding) *Finding {
	if fi, ok := b.findings[string(f.ID)]; ok {
		return fi
	}
	fi := &Finding{
		ID:          string(f.ID),
		Name:        f.Name,
		Description: f.Description,
		Link:        f.Link,
		Severity:    severity(f.CVSSScore),
		CVSSScore:   f.CVSSScore,
		CVSSVector:  f.CVSSVector,
		CWEID:       f.CWEID,
		CAPECID:     f.CAPECID,
		OWASP:       f.OWASP,
		Tags:        slices.Clone(f.Tags),
	}
	for _, imp := range f.Implies {
		fi.Implies = append(fi.Implies, string(imp))
	}
	b.findings[fi.ID] = fi
	return fi
}

func (b *builder) check(c harnessx.Check) Check {
	chk := Check{
		ID:          string(c.ID),
		Name:        c.Name,
		Description: c.Description,
		Tags:        slices.Clone(c.Tags),
		Confidence:  string(c.Confidence),
		Requests:    c.Cost.Requests,
		Weight:      string(c.Cost.Weight),
		Intrusive:   c.Intrusive,
		Internal:    c.Internal,
	}
	for _, d := range c.DependsOn {
		chk.DependsOn = append(chk.DependsOn, string(d))
		b.dependedBy[string(d)] = append(b.dependedBy[string(d)], chk.ID)
	}
	for _, f := range c.Findings {
		fi := b.finding(f)
		fi.Checks = append(fi.Checks, chk.ID)
		chk.Findings = append(chk.Findings, fi.ID)
		chk.CVSSScore = max(chk.CVSSScore, fi.CVSSScore)
	}
	if len(chk.Findings) > 0 {
		chk.Severity = severity(chk.CVSSScore)
	}
	return chk
}

func (b *builder) linkFindings() []Finding {
	for _, fi := range b.findings {
		for _, imp := range fi.Implies {
			if target, ok := b.findings[imp]; ok {
				target.ImpliedBy = append(target.ImpliedBy, fi.ID)
			}
		}
	}
	out := make([]Finding, 0, len(b.findings))
	for _, fi := range b.findings {
		fi.Checks = sortedUnique(fi.Checks)
		fi.ImpliedBy = sortedUnique(fi.ImpliedBy)
		out = append(out, *fi)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Findings returns every finding of defs, to describe the findings no check
// declares: New(tool, engine, Findings(catalog)...).
func Findings(defs *checkdef.Catalog) []harnessx.Finding {
	all := defs.All()
	out := make([]harnessx.Finding, len(all))
	for i, d := range all {
		out[i] = d.Finding()
	}
	return out
}

func severity(cvss float64) string {
	if cvss <= 0 {
		return "info"
	}
	return string(score.Label(cvss))
}

func sortedUnique(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	s = slices.Clone(s)
	slices.Sort(s)
	return slices.Compact(s)
}

// Check returns the check id.
func (c Catalog) Check(id string) (Check, bool) {
	for _, chk := range c.Checks {
		if chk.ID == id {
			return chk, true
		}
	}
	return Check{}, false
}

// Finding returns the finding id.
func (c Catalog) Finding(id string) (Finding, bool) {
	for _, f := range c.Findings {
		if f.ID == id {
			return f, true
		}
	}
	return Finding{}, false
}

// Filter selects catalog entries. Zero fields match everything.
type Filter struct {
	Query    string
	Tag      string
	CWE      string
	OWASP    string
	Severity string
	MinCVSS  float64
	Internal bool
}

func (f Filter) matchText(fields ...string) bool {
	q := strings.ToLower(strings.TrimSpace(f.Query))
	if q == "" {
		return true
	}
	for _, s := range fields {
		if strings.Contains(strings.ToLower(s), q) {
			return true
		}
	}
	return false
}

func hasFold(list []string, v string) bool {
	return slices.ContainsFunc(list, func(s string) bool { return strings.EqualFold(s, v) })
}

func normalizeCWE(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	if s != "" && !strings.HasPrefix(s, "CWE-") {
		s = "CWE-" + s
	}
	return s
}

func (f Filter) matchFinding(fi Finding) bool {
	switch {
	case f.Tag != "" && !hasFold(fi.Tags, f.Tag),
		f.CWE != "" && normalizeCWE(fi.CWEID) != normalizeCWE(f.CWE),
		f.OWASP != "" && !strings.EqualFold(fi.OWASP, f.OWASP),
		f.Severity != "" && !strings.EqualFold(fi.Severity, f.Severity),
		fi.CVSSScore < f.MinCVSS:
		return false
	}
	return f.matchText(append([]string{fi.ID, fi.Name, fi.Description, fi.CWEID, fi.CAPECID, fi.OWASP}, fi.Tags...)...)
}

// FilterFindings returns the findings f selects.
func (c Catalog) FilterFindings(f Filter) []Finding {
	var out []Finding
	for _, fi := range c.Findings {
		if f.matchFinding(fi) {
			out = append(out, fi)
		}
	}
	return out
}

// FilterChecks returns the checks f selects. A check matches a finding
// criterion (CWE, OWASP, severity, CVSS) through one of its findings.
func (c Catalog) FilterChecks(f Filter) []Check {
	var out []Check
	for _, chk := range c.Checks {
		if c.matchCheck(f, chk) {
			out = append(out, chk)
		}
	}
	return out
}

func (c Catalog) matchCheck(f Filter, chk Check) bool {
	if chk.Internal && !f.Internal || f.Tag != "" && !hasFold(chk.Tags, f.Tag) {
		return false
	}
	if byFinding := (Filter{CWE: f.CWE, OWASP: f.OWASP, Severity: f.Severity, MinCVSS: f.MinCVSS}); byFinding != (Filter{}) {
		if !slices.ContainsFunc(chk.Findings, func(id string) bool {
			fi, ok := c.Finding(id)
			return ok && byFinding.matchFinding(fi)
		}) {
			return false
		}
	}
	return f.matchText(append(append([]string{chk.ID, chk.Name, chk.Description}, chk.Tags...), chk.Findings...)...)
}
