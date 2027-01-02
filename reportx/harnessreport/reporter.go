// Package harnessreport bridges harnessx's live Reporter hooks to reportx,
// so a reportx report is built and delivered with no post-scan glue code
// required in the caller.
package harnessreport

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/reportx/enrich"
	"github.com/cerberauth/reportx/evidence"
	"github.com/cerberauth/reportx/format"
	"github.com/cerberauth/reportx/score"
)

// Sink is an alias for reportx.Sink, kept so callers configuring a Reporter
// don't need to import reportx directly for it.
type Sink = reportx.Sink

// Config configures a Reporter.
type Config struct {
	ToolName    string
	ToolVersion string
	Title       string
	Sinks       []Sink

	// ShowAllFindings disables the default behavior of only writing
	// vulnerable findings to stdout - with it set, stdout gets every
	// finding, vulnerable or not, just like every other sink. Sinks other
	// than stdout (files, HTTP transports, ...) always receive every
	// finding regardless of this flag.
	ShowAllFindings bool

	// MinConfidence hides the findings less certain than it from the terminal
	// view on stdout, followed by a note saying how many. Every other output
	// gets every finding, and so does a machine-readable format on stdout.
	MinConfidence reportx.Confidence

	// RedactOptions adds to the credentials masked in the evidence, such as
	// the values the scan sends in a custom header.
	RedactOptions []enrich.RedactOption

	// Checks are the scan's checks, for their names and the classification
	// of the findings they report.
	Checks []harnessx.Check

	// BaselineCheckID, if set, marks a check whose Result carries an int
	// baseline status code rather than a finding; it's excluded from
	// findings.
	BaselineCheckID harnessx.CheckID
}

// Reporter implements harnessx.Reporter, accumulating results live during a
// scan and building/delivering a reportx report once the scan completes.
type Reporter struct {
	ctx context.Context
	cfg Config

	mu          sync.Mutex
	target      string
	results     []resolvedResult
	clean       []reportx.Finding
	obsFindings []reportx.Finding
	scanErrors  []reportx.ScanError
	coverage    reportx.Coverage
	err         error

	checks map[harnessx.CheckID]harnessx.Check
}

// New returns a Reporter ready to be registered via harnessx.WithReporters.
func New(ctx context.Context, cfg Config) *Reporter {
	checks := make(map[harnessx.CheckID]harnessx.Check, len(cfg.Checks))
	for _, c := range cfg.Checks {
		checks[c.ID] = c
	}
	return &Reporter{ctx: ctx, cfg: cfg, checks: checks}
}

func (r *Reporter) OnScanStart(target harnessx.Target, _ int) {
	r.mu.Lock()
	r.target = target.URL
	r.mu.Unlock()
}

func (r *Reporter) OnCheckStart(harnessx.Check, harnessx.Target, *harnessx.Resource) {}

func (r *Reporter) OnCheckComplete(result harnessx.Result) {
	r.recordScanStatus(result)

	if r.cfg.BaselineCheckID != "" && result.CheckID == r.cfg.BaselineCheckID {
		return
	}

	check := r.checks[result.CheckID]
	pr, ok := harnessx.DataAs[Result](result)

	obsFindings := observationFindings(check, result.Observations, pr, ok, r.cfg.RedactOptions...)

	if !ok {
		if !result.Skipped {
			if len(obsFindings) > 0 {
				r.mu.Lock()
				r.obsFindings = append(r.obsFindings, obsFindings...)
				r.mu.Unlock()
			}
			return
		}
		pr = Result{Skipped: true, SkipReason: result.SkipReason}
	}

	if pr.Name == "" {
		pr.Name = check.Name
	}
	r.mu.Lock()
	if pr.Vulnerable {
		r.results = append(r.results, resolvedResult{Result: pr, check: check, finding: findingOf(check, pr.FindingID)})
	}
	r.obsFindings = append(r.obsFindings, obsFindings...)
	r.mu.Unlock()
}

// recordScanStatus counts result towards the report's coverage and, if the
// check failed, records it as a scan error so the report doesn't read as "no
// issue" for something that was never fully evaluated. Every result counts,
// including the baseline check's, since a failed baseline invalidates the
// checks compared against it.
func (r *Reporter) recordScanStatus(result harnessx.Result) {
	r.mu.Lock()
	defer r.mu.Unlock()

	switch result.Status() {
	case harnessx.StatusError:
		r.coverage.Errored++
		r.scanErrors = append(r.scanErrors, reportx.ScanError{
			CheckID:  string(result.CheckID),
			Resource: result.ResourceID,
			Message:  result.Err.Error(),
		})
	case harnessx.StatusSkipped:
		r.coverage.Skipped++
	default:
		r.coverage.Run++
	}
}

// findingFromObservation converts a harnessx.Observation — a check-emitted,
// finding-worthy record independent of the Data/DataAs[Result] convention —
// into a reportx.Finding, falling back to the check's CheckDef for the
// scoring/classification metadata Observation doesn't carry itself.
// references holds the check's documentation link. reportx reserves
// Finding.URL for the affected endpoint, and reads the documentation link from
// References[0] (the SARIF rule helpUri).
func references(link string) []string {
	if link == "" {
		return nil
	}
	return []string{link}
}

// observationFindings converts the observations of a result, leaving out
// those of the finding a vulnerable Result in Data already reports.
func observationFindings(check harnessx.Check, observations []harnessx.Observation, pr Result, hasPR bool, redact ...enrich.RedactOption) []reportx.Finding {
	var out []reportx.Finding
	for _, obs := range observations {
		if obs.Informational {
			out = append(out, findingFromObservation(obs, harnessx.Finding{}, redact...))
			continue
		}
		finding := findingOf(check, obs.FindingID)
		if hasPR && pr.Vulnerable && finding.ID == findingOf(check, pr.FindingID).ID {
			continue
		}
		obs.Confidence = cmp.Or(obs.Confidence, check.Confidence)
		out = append(out, findingFromObservation(obs, finding, redact...))
	}
	return out
}

// findingOf returns the definition of id among the findings chk declares, or
// its only finding when id is empty.
func findingOf(chk harnessx.Check, id harnessx.FindingID) harnessx.Finding {
	if id == "" && len(chk.Findings) == 1 {
		return chk.Findings[0]
	}
	for _, f := range chk.Findings {
		if f.ID == id {
			return f
		}
	}
	return harnessx.Finding{ID: id}
}

// classify sets the classification of finding f on rf.
func classify(rf *reportx.Finding, f harnessx.Finding) {
	rf.References = references(f.Link)
	rf.CWEID = f.CWEID
	rf.CAPECID = f.CAPECID
	rf.OwaspTop10 = f.OWASP
	rf.CVSS40Score = f.CVSSScore
	rf.CVSS40Vector = f.CVSSVector
	rf.Tags = f.Tags
	if f.CVSSScore > 0 {
		rf.Severity = score.Label(f.CVSSScore)
	}
	if f.ID != "" {
		if rf.Extra == nil {
			rf.Extra = map[string]string{}
		}
		rf.Extra["finding_id"] = string(f.ID)
	}
}

func findingFromObservation(obs harnessx.Observation, finding harnessx.Finding, redact ...enrich.RedactOption) reportx.Finding {
	f := reportx.Finding{
		ID:          obs.Title,
		Title:       obs.Title,
		Description: obs.Description,
		Status:      reportx.StatusActive,
		Confidence:  reportx.Confidence(obs.Confidence),
	}
	classify(&f, finding)
	if obs.Informational {
		f.Severity = reportx.SeverityInfo
	}
	if ev := Evidence(obs.Evidence, obs.Exchange, obs.Baseline, redact...); ev != nil {
		f.Evidence = ev
	} else if obs.Evidence != "" {
		f.Evidence = &evidence.CustomEvidence{Data: map[string]any{"evidence": obs.Evidence}}
	}
	if len(obs.Metadata) > 0 {
		if f.Extra == nil {
			f.Extra = map[string]string{}
		}
		for k, v := range obs.Metadata {
			f.Extra[k] = v
		}
	}
	return f
}

// cleanFindings lists, as mitigated findings, the finding types the scan
// tested without observing them, so a report shows what was tested and found
// nothing.
func cleanFindings(coverage []harnessx.FindingCoverage) []reportx.Finding {
	var out []reportx.Finding
	for _, c := range coverage {
		if c.Status != harnessx.FindingClean {
			continue
		}
		f := reportx.Finding{
			ID:          string(c.Finding.ID),
			Title:       cmp.Or(c.Finding.Name, string(c.Finding.ID)),
			Description: c.Finding.Description,
			Status:      reportx.StatusMitigated,
		}
		classify(&f, c.Finding)
		checks := make([]string, len(c.Checks))
		for i, id := range c.Checks {
			checks[i] = string(id)
		}
		f.Extra["checks"] = strings.Join(checks, ",")
		out = append(out, f)
	}
	return out
}

func (r *Reporter) OnScanComplete(summary harnessx.ScanSummary) {
	r.mu.Lock()
	r.clean = cleanFindings(summary.Coverage)
	target := r.target
	results := r.results
	obsFindings := r.obsFindings
	r.mu.Unlock()

	err := r.build(r.ctx, target, results, obsFindings)

	r.mu.Lock()
	r.err = err
	r.mu.Unlock()
}

// Err returns any error from building, writing, or sending the reportx
// report. Safe to call once the harnessx engine.Run that registered this
// Reporter has returned, since OnScanComplete runs synchronously beforehand.
func (r *Reporter) Err() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

type resolvedResult struct {
	Result
	check   harnessx.Check
	finding harnessx.Finding
}

// findingFromResult converts a vulnerable Result into a reportx.Finding.
func findingFromResult(pr resolvedResult, target string, redact ...enrich.RedactOption) reportx.Finding {
	f := reportx.Finding{
		ID:          pr.Name,
		Title:       pr.Name,
		Description: cmp.Or(pr.finding.Description, pr.check.Description),
		URL:         target,
		Status:      reportx.StatusActive,
		Parameter:   pr.Payload,
		Confidence:  reportx.Confidence(cmp.Or(pr.Confidence, pr.check.Confidence)),
	}
	classify(&f, pr.finding)

	ev := &evidence.HTTPEvidence{}
	if pr.Status != 0 {
		ev.RequestMethod = "GET"
		ev.RequestURL = target
		ev.ResponseStatus = pr.Status
	}
	f.Evidence = ev
	if exchanged := Evidence("", pr.Exchange, pr.Baseline, redact...); exchanged != nil {
		f.Evidence = exchanged
	}

	if pr.Extra != "" {
		if f.Extra == nil {
			f.Extra = map[string]string{}
		}
		f.Extra["detail"] = pr.Extra
	}
	return f
}

// build constructs a reportx.Report from accumulated results and
// writes/sends it. Every finding, vulnerable or not, is part of the report;
// stdout is the one exception, where only vulnerable findings are shown
// unless Config.ShowAllFindings is set.
func (r *Reporter) build(ctx context.Context, target string, results []resolvedResult, obsFindings []reportx.Finding) error {
	findings, vulnerable := mergeFindings(obsFindings, results, target, r.cfg.RedactOptions...)
	r.mu.Lock()
	for _, f := range r.clean {
		f.URL = target
		findings = append(findings, f)
		vulnerable = append(vulnerable, false)
	}
	r.mu.Unlock()

	r.mu.Lock()
	scanErrors := append([]reportx.ScanError(nil), r.scanErrors...)
	coverage := r.coverage
	r.mu.Unlock()

	reportTarget := target
	if reportTarget == "" {
		reportTarget = "(offline)"
	}

	report, err := reportx.NewBuilder().
		Tool(r.cfg.ToolName, r.cfg.ToolVersion).
		Target(reportTarget).
		Title(r.cfg.Title).
		Findings(findings).
		Errors(scanErrors).
		Coverage(coverage.Run, coverage.Skipped, coverage.Errored).
		Enrich(enrich.EnrichAll).
		Build(ctx)
	if err != nil {
		return err
	}

	return r.deliver(ctx, report, vulnerable)
}

// mergeFindings turns observations and vulnerable check results into
// findings, along with whether each one is vulnerable.
func mergeFindings(obsFindings []reportx.Finding, results []resolvedResult, target string, redact ...enrich.RedactOption) ([]reportx.Finding, []bool) {
	findings := append([]reportx.Finding{}, obsFindings...)
	vulnerable := make([]bool, len(obsFindings))
	for i := range vulnerable {
		vulnerable[i] = true
		findings[i].URL = target
	}
	for _, pr := range results {
		findings = append(findings, findingFromResult(pr, target, redact...))
		vulnerable = append(vulnerable, true)
	}
	return findings, vulnerable
}

// deliver sends report to every sink, narrowing what stdout shows.
func (r *Reporter) deliver(ctx context.Context, report *reportx.Report, vulnerable []bool) error {
	stdout := report
	if !r.cfg.ShowAllFindings {
		vulnOnly := *report
		vulnOnly.Findings = nil
		for i, f := range report.Findings {
			if vulnerable[i] {
				vulnOnly.Findings = append(vulnOnly.Findings, f)
			}
		}
		stdout = &vulnOnly
	}

	var errs []error
	for _, s := range r.cfg.Sinks {
		rep, hidden := report, 0
		if isStdout(s) {
			rep = stdout
			if isTerminal(s) {
				rep, hidden = TerminalView(rep, r.cfg.MinConfidence)
			}
		}
		if err := rep.DeliverAll(ctx, []Sink{s}); err != nil {
			errs = append(errs, err)
		}
		if hidden > 0 {
			if _, err := fmt.Fprintln(s.Writer, HiddenNotice(hidden, r.cfg.MinConfidence)); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// TerminalView returns report without the findings less certain than minimum,
// and how many were left out.
func TerminalView(report *reportx.Report, minimum reportx.Confidence) (*reportx.Report, int) {
	view := *report
	view.Findings = report.FindingsAtLeast(minimum)
	return &view, len(report.Findings) - len(view.Findings)
}

// HiddenNotice tells the terminal user that hidden findings below minimum were
// left out, and how to show them.
func HiddenNotice(hidden int, minimum reportx.Confidence) string {
	noun := "findings"
	if hidden == 1 {
		noun = "finding"
	}
	return fmt.Sprintf("%d %s below %s confidence hidden, show with --min-confidence %s", hidden, noun, minimum, reportx.ConfidenceTentative)
}

// isTerminal reports whether s renders the terminal view. It goes by media
// type, so that a tool's wrapper around the terminal formatter counts too.
func isTerminal(s Sink) bool {
	return s.Formatter.MediaType() == format.NewTerminalFormatter().MediaType()
}

// isStdout reports whether s writes directly to stdout - the one sink whose
// display is limited to vulnerable findings by default.
func isStdout(s Sink) bool {
	return s.Writer == os.Stdout
}
