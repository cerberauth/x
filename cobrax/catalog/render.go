package catalog

import (
	"cmp"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

// Ref is a catalog entry a detail view links to.
type Ref struct {
	Kind string
	ID   string
}

const (
	kindCheck   = "check"
	kindFinding = "finding"
)

type styler struct {
	title   func(string) string
	heading func(string) string
	label   func(string) string
	sev     func(string) string
	ref     func(n int, s string) string
}

func plainStyler() styler {
	id := func(s string) string { return s }
	return styler{
		title:   id,
		heading: id,
		label:   id,
		sev:     strings.ToUpper,
		ref:     func(_ int, s string) string { return s },
	}
}

type detail struct {
	b    strings.Builder
	st   styler
	refs []Ref
}

func (d *detail) field(label, value string) {
	if value == "" {
		return
	}
	fmt.Fprintf(&d.b, "%s %s\n", d.st.label(fmt.Sprintf("%-11s", label+":")), value)
}

func (d *detail) section(title string) {
	fmt.Fprintf(&d.b, "\n%s\n", d.st.heading(title))
}

func (d *detail) link(kind, id, text string) {
	d.refs = append(d.refs, Ref{Kind: kind, ID: id})
	fmt.Fprintf(&d.b, "  %s\n", d.st.ref(len(d.refs), text))
}

func (c Catalog) findingLine(id string) string {
	if fi, ok := c.Finding(id); ok {
		return fmt.Sprintf("%s  %s (%s %.1f)", fi.ID, fi.Name, strings.ToUpper(fi.Severity), fi.CVSSScore)
	}
	return id
}

func (c Catalog) checkLine(id string) string {
	if chk, ok := c.Check(id); ok && chk.Name != "" {
		return fmt.Sprintf("%s  %s", chk.ID, chk.Name)
	}
	return id
}

func (c Catalog) renderFinding(fi Finding, st styler) (string, []Ref) {
	d := &detail{st: st}
	fmt.Fprintf(&d.b, "%s\n", st.title(fi.Name))
	d.field("Finding", fi.ID)
	d.field("Severity", fmt.Sprintf("%s (CVSS %.1f)", st.sev(fi.Severity), fi.CVSSScore))
	d.field("CVSS 4.0", fi.CVSSVector)
	d.field("CWE", fi.CWEID)
	d.field("CAPEC", fi.CAPECID)
	d.field("OWASP", fi.OWASP)
	d.field("Tags", strings.Join(fi.Tags, ", "))
	if fi.Description != "" {
		d.section("Description")
		fmt.Fprintf(&d.b, "%s\n", fi.Description)
	}
	d.links(fmt.Sprintf("Reported by %s", plural(len(fi.Checks), "check")), kindCheck, fi.Checks, c.checkLine)
	d.links("Implies (checks reporting only these are skipped once it is found)", kindFinding, fi.Implies, c.findingLine)
	d.links("Implied by", kindFinding, fi.ImpliedBy, c.findingLine)
	if fi.Link != "" {
		d.section("Documentation")
		fmt.Fprintf(&d.b, "%s\n", fi.Link)
	}
	return d.b.String(), d.refs
}

func (c Catalog) renderCheck(chk Check, st styler) (string, []Ref) {
	d := &detail{st: st}
	fmt.Fprintf(&d.b, "%s\n", st.title(chk.Name))
	d.field("Check", chk.ID)
	if chk.Reconnaissance() {
		d.field("Type", "reconnaissance (reports no finding)")
	} else {
		d.field("Severity", fmt.Sprintf("up to %s (CVSS %.1f)", st.sev(chk.Severity), chk.CVSSScore))
	}
	d.field("Confidence", chk.Confidence)
	d.field("Cost", costText(chk))
	d.field("Notes", notesText(chk))
	d.field("Tags", strings.Join(chk.Tags, ", "))
	if chk.Description != "" {
		d.section("Description")
		fmt.Fprintf(&d.b, "%s\n", chk.Description)
	}
	d.links("Findings", kindFinding, chk.Findings, c.findingLine)
	d.links("Depends on", kindCheck, chk.DependsOn, c.checkLine)
	d.links("Required by", kindCheck, chk.DependedBy, c.checkLine)
	return d.b.String(), d.refs
}

func (d *detail) links(title, kind string, ids []string, line func(string) string) {
	if len(ids) == 0 {
		return
	}
	d.section(title)
	for _, id := range ids {
		d.link(kind, id, line(id))
	}
}

func costText(chk Check) string {
	var cost []string
	if chk.Weight != "" {
		cost = append(cost, chk.Weight)
	}
	if chk.Requests > 0 {
		cost = append(cost, fmt.Sprintf("~%s per run", plural(chk.Requests, "request")))
	}
	return strings.Join(cost, ", ")
}

func notesText(chk Check) string {
	var notes []string
	if chk.Intrusive {
		notes = append(notes, "intrusive (changes state on the target)")
	}
	if chk.Internal {
		notes = append(notes, "internal (never reported)")
	}
	return strings.Join(notes, "; ")
}

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func writeFindingTable(w io.Writer, findings []Finding) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSEVERITY\tCVSS\tCWE\tOWASP\tNAME")
	for _, f := range findings {
		fmt.Fprintf(tw, "%s\t%s\t%.1f\t%s\t%s\t%s\n", f.ID, strings.ToUpper(f.Severity), f.CVSSScore, f.CWEID, f.OWASP, f.Name)
	}
	return tw.Flush()
}

func writeCheckTable(w io.Writer, checks []Check) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSEVERITY\tCONFIDENCE\tCOST\tFINDINGS\tNAME")
	for _, c := range checks {
		sev := "-"
		if !c.Reconnaissance() {
			sev = strings.ToUpper(c.Severity)
		}
		cost := c.Weight
		if cost == "" {
			cost = "-"
		}
		if c.Intrusive {
			cost += ",intrusive"
		}
		confidence := cmp.Or(c.Confidence, "-")
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n", c.ID, sev, confidence, cost, len(c.Findings), c.Name)
	}
	return tw.Flush()
}
