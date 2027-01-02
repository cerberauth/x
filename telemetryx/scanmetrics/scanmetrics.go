// Package scanmetrics reports the outcome of a harnessx scan to Argvio as
// product metrics, so every CerberAuth scanner (jwtop, cache-detective,
// proxyaudit, ...) gets the same scan dashboards.
//
// Register a Reporter next to the report reporter:
//
//	harnessx.WithReporters(reportxReporter, scanmetrics.New(ctx, scanmetrics.Config{
//		Checks:          checks,
//		BaselineCheckID: baselineID,
//	}))
//
// and declare the metrics in the CLI's metric catalog (see WriteCatalog):
//
//   - scan.checks (counter, dims: status): one per check result, by status
//     passed, vulnerable, skipped or error.
//   - scan.vulnerable (counter, dims: check, severity): one per vulnerable
//     check result. Superseded by scan.finding-found.
//   - scan.findings (value, dims: severity): findings per scan, recorded once
//     per scan for every severity, zeros included.
//   - scan.check-duration (duration, dims: check): how long each check that
//     ran took.
//   - scan.finding-tested (counter, dims: finding): one per finding type a
//     check actually tested, found or clean.
//   - scan.finding-found (counter, dims: finding, severity): one per finding
//     type a check observed.
//   - scan.finding-results (counter, dims: status): every finding result, by
//     found, clean, covered, skipped, over-budget or error.
//   - scan.check-requests (value, dims: check): requests one check run made.
//   - scan.check-cost-weight (counter, dims: weight): checks run, by declared
//     weight.
//   - scan.short-circuit (counter, dims: check, outcome): short-circuit
//     decisions. Every shadow decision counts as would-skip, and a miss also
//     counts as would-skip-missed, so the miss rate is one over the other.
//   - scan.short-circuit-saved-requests (counter, dims: check) and
//     scan.short-circuit-saved-time (duration, dims: check): what skipped
//     checks would have cost, measured in shadow mode, declared when skipped.
//   - scan.budget-excluded (counter, dims: check): checks left out by a budget.
//
// Each reported check is also recorded once as a step of the running command
// (argvio.Client.RecordStep), with its status, duration, runs, requests and
// the findings it tested, whatever the number of resources or scans it ran on.
//
// The short-circuit mode and the use of a budget are recorded as features.
// Only identifiers chosen in code are sent: check and finding IDs, statuses
// and severities, never a target, a resource, an observation's text or
// evidence.
package scanmetrics

import (
	"context"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx/score"
	"github.com/getargvio/argvio-go"

	"github.com/cerberauth/x/reportx/harnessreport"
)

// Metric names, for the CLI's metric catalog.
const (
	MetricChecks     = "scan.checks"
	MetricVulnerable = "scan.vulnerable"
	MetricFindings   = "scan.findings"

	MetricCheckDuration = "scan.check-duration"

	MetricFindingTested  = "scan.finding-tested"
	MetricFindingFound   = "scan.finding-found"
	MetricFindingResults = "scan.finding-results"

	MetricCheckRequests   = "scan.check-requests"
	MetricCheckCostWeight = "scan.check-cost-weight"

	MetricShortCircuit              = "scan.short-circuit"
	MetricShortCircuitSavedRequests = "scan.short-circuit-saved-requests"
	MetricShortCircuitSavedTime     = "scan.short-circuit-saved-time"
	MetricBudgetExcluded            = "scan.budget-excluded"
)

// Check statuses, the values of scan.checks' status dimension.
const (
	StatusPassed     = "passed"
	StatusVulnerable = "vulnerable"
	StatusSkipped    = "skipped"
	StatusError      = "error"
)

// Finding result statuses, the values of scan.finding-results' status dimension.
var FindingStatuses = []string{"found", "clean", "covered", StatusSkipped, "over-budget", StatusError}

// Short-circuit outcomes, the values of scan.short-circuit's outcome dimension.
var ShortCircuitOutcomes = []string{"would-skip", "would-skip-missed", "skipped"}

// Weights, the values of scan.check-cost-weight's weight dimension.
var Weights = []string{"light", "medium", "heavy"}

// Severities, the values of the severity dimension, most severe first.
var Severities = []string{"critical", "high", "medium", "low", "info"}

// Config configures a Reporter.
type Config struct {
	// Checks are the scan's checks. Their findings give each finding's
	// severity, and their Cost the declared weight. When set, results of
	// checks not in it (helpers that fetch or probe for other checks) are
	// left out.
	Checks []harnessx.Check

	// BaselineCheckID, if set, is a check that only measures the target's
	// normal behaviour and is left out of the metrics.
	BaselineCheckID harnessx.CheckID

	// CountFindings, if set, counts the findings of a result for CLIs whose
	// checks return their own finding type in Result.Data. ok false falls
	// back to the default: one per observation, plus one for a vulnerable
	// harnessreport.Result without an observation of its finding.
	CountFindings func(harnessx.Result) (n int, ok bool)

	// ErrorReason, if set, names the class of a check's error, sent as the
	// reason of its step. It must return an identifier fixed in code, never
	// the error's message. By default only timeouts and cancellations are
	// named.
	ErrorReason func(error) string
}

type sink interface {
	add(name string, n int64, dims ...string)
	value(name string, v float64, dims ...string)
	duration(name string, d time.Duration, dims ...string)
	feature(name string)
	step(s argvio.Step)
}

// Reporter implements harnessx.Reporter.
type Reporter struct {
	ctx    context.Context
	cfg    Config
	checks map[harnessx.CheckID]harnessx.Check
	out    sink

	mu         sync.Mutex
	bySeverity map[string]int
	steps      stepSet
}

// New returns a Reporter ready to be registered with harnessx.WithReporters.
func New(ctx context.Context, cfg Config) *Reporter {
	checks := make(map[harnessx.CheckID]harnessx.Check, len(cfg.Checks))
	for _, c := range cfg.Checks {
		checks[c.ID] = c
	}
	return &Reporter{ctx: ctx, cfg: cfg, checks: checks, out: argvioSink{ctx}, bySeverity: map[string]int{}, steps: stepSet{}}
}

func (r *Reporter) OnScanStart(harnessx.Target, int) {
	r.mu.Lock()
	r.bySeverity = map[string]int{}
	r.mu.Unlock()
}

func (r *Reporter) OnCheckStart(harnessx.Check, harnessx.Target, *harnessx.Resource) {}

func (r *Reporter) OnCheckComplete(result harnessx.Result) {
	if !r.reported(result.CheckID) {
		return
	}
	check := r.checks[result.CheckID]
	id := Identifier(string(result.CheckID))
	if !result.Skipped {
		r.out.duration(MetricCheckDuration, result.Duration, id)
		r.out.value(MetricCheckRequests, float64(result.Requests), id)
		r.out.add(MetricCheckCostWeight, 1, weight(check.Cost.Weight))
	}

	status, perSeverity := r.outcome(check, result)
	r.out.add(MetricChecks, 1, status)
	if status == StatusVulnerable {
		r.out.add(MetricVulnerable, 1, id, worst(perSeverity))
		r.mu.Lock()
		for sev, n := range perSeverity {
			r.bySeverity[sev] += n
		}
		r.mu.Unlock()
	}

	r.addToStep(check, status, result)
	r.recordFindings(check, result)
	r.recordShortCircuit(check, result, id)
	if result.Skipped && result.SkipReason == harnessx.SkipReasonOverBudget {
		r.out.add(MetricBudgetExcluded, 1, id)
	}
}

func (r *Reporter) recordFindings(check harnessx.Check, result harnessx.Result) {
	for _, fr := range result.Findings {
		fid := Identifier(string(fr.FindingID))
		switch fr.Status {
		case harnessx.FindingFound:
			r.out.add(MetricFindingTested, 1, fid)
			r.out.add(MetricFindingFound, 1, fid, severityOf(findingOf(check, fr.FindingID)))
		case harnessx.FindingClean:
			r.out.add(MetricFindingTested, 1, fid)
		}
		r.out.add(MetricFindingResults, 1, findingStatus(fr))
	}
}

func (r *Reporter) recordShortCircuit(check harnessx.Check, result harnessx.Result, id string) {
	switch result.ShortCircuit {
	case harnessx.ShortCircuitSkipped:
		r.out.add(MetricShortCircuit, 1, id, string(harnessx.ShortCircuitSkipped))
		r.out.add(MetricShortCircuitSavedRequests, int64(check.Cost.Requests), id)
	case harnessx.ShortCircuitWouldSkip, harnessx.ShortCircuitWouldSkipMissed:
		r.out.add(MetricShortCircuit, 1, id, string(harnessx.ShortCircuitWouldSkip))
		if result.ShortCircuit == harnessx.ShortCircuitWouldSkipMissed {
			r.out.add(MetricShortCircuit, 1, id, string(harnessx.ShortCircuitWouldSkipMissed))
		}
		r.out.add(MetricShortCircuitSavedRequests, int64(result.Requests), id)
		r.out.duration(MetricShortCircuitSavedTime, result.Duration, id)
	}
}

func (r *Reporter) OnScanComplete(summary harnessx.ScanSummary) {
	for _, c := range summary.Coverage {
		if len(c.Checks) == 0 && c.Reason == harnessx.NotTestedFiltered {
			r.out.add(MetricFindingResults, 1, StatusSkipped)
		}
	}
	switch summary.ShortCircuit {
	case harnessx.ShortCircuitShadow:
		r.out.feature("scan.short-circuit-shadow")
	case harnessx.ShortCircuitOn:
		r.out.feature("scan.short-circuit-on")
	}
	if summary.Budget > 0 {
		r.out.feature("scan.budget")
	}

	r.completeSteps()

	r.mu.Lock()
	defer r.mu.Unlock()
	for _, sev := range Severities {
		r.out.value(MetricFindings, float64(r.bySeverity[sev]), sev)
	}
}

func (r *Reporter) reported(id harnessx.CheckID) bool {
	if r.cfg.BaselineCheckID != "" && id == r.cfg.BaselineCheckID {
		return false
	}
	if len(r.checks) > 0 {
		_, ok := r.checks[id]
		return ok
	}
	return true
}

// outcome classifies result and counts its findings by severity: one per
// observation, plus one for a vulnerable harnessreport.Result that has no
// observation of its finding.
func (r *Reporter) outcome(check harnessx.Check, result harnessx.Result) (string, map[string]int) {
	pr, hasPR := harnessx.DataAs[harnessreport.Result](result)
	switch {
	case result.Err != nil || (hasPR && pr.Err != nil):
		return StatusError, nil
	case result.Skipped || (hasPR && pr.Skipped):
		return StatusSkipped, nil
	}
	counts := r.count(check, result, pr, hasPR)
	if len(counts) == 0 {
		return StatusPassed, nil
	}
	return StatusVulnerable, counts
}

func (r *Reporter) count(check harnessx.Check, result harnessx.Result, pr harnessreport.Result, hasPR bool) map[string]int {
	counts := map[string]int{}
	observed := map[harnessx.FindingID]bool{}
	for _, o := range result.Observations {
		if o.Informational {
			continue
		}
		f := findingOf(check, o.FindingID)
		counts[severityOf(f)]++
		observed[f.ID] = true
	}
	if hasPR && pr.Vulnerable {
		f := findingOf(check, pr.FindingID)
		if !observed[f.ID] {
			counts[severityOf(f)]++
		}
	}
	if len(counts) == 0 && r.cfg.CountFindings != nil {
		if n, ok := r.cfg.CountFindings(result); ok && n > 0 {
			counts[severityOf(worstFinding(check))] += n
		}
	}
	return counts
}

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

func worstFinding(chk harnessx.Check) harnessx.Finding {
	var w harnessx.Finding
	for _, f := range chk.Findings {
		if f.CVSSScore >= w.CVSSScore {
			w = f
		}
	}
	return w
}

func severityOf(f harnessx.Finding) string {
	return string(score.Label(f.CVSSScore))
}

func worst(counts map[string]int) string {
	for _, sev := range Severities {
		if counts[sev] > 0 {
			return sev
		}
	}
	return "info"
}

func weight(w harnessx.Weight) string {
	if w == "" {
		return string(harnessx.WeightMedium)
	}
	for _, known := range Weights {
		if string(w) == known {
			return known
		}
	}
	return "other"
}

func findingStatus(fr harnessx.FindingResult) string {
	switch fr.Status {
	case harnessx.FindingFound:
		return "found"
	case harnessx.FindingClean:
		return "clean"
	case harnessx.FindingCovered:
		return "covered"
	}
	switch fr.Reason {
	case harnessx.NotTestedError:
		return StatusError
	case harnessx.NotTestedOverBudget:
		return "over-budget"
	}
	return StatusSkipped
}

// Identifier turns a check or finding ID chosen in code into an Argvio
// identifier (^[a-z0-9][a-z0-9._-]*$, at most 64 bytes): lower case, every run
// of other characters becomes one "-", leading and trailing ones are dropped.
// "kidinjection (path)" becomes "kidinjection-path".
func Identifier(id string) string {
	s := strings.Trim(nonIdentifier.ReplaceAllString(strings.ToLower(id), "-"), "._-")
	if len(s) > 64 {
		s = strings.TrimRight(s[:64], "._-")
	}
	if s == "" {
		return "other"
	}
	return s
}

var nonIdentifier = regexp.MustCompile(`[^a-z0-9._-]+`)

var (
	counters = map[string]*argvio.Counter{
		MetricChecks:                    argvio.NewCounter(MetricChecks, argvio.Dims("status")),
		MetricVulnerable:                argvio.NewCounter(MetricVulnerable, argvio.Dims("check", "severity")),
		MetricFindingTested:             argvio.NewCounter(MetricFindingTested, argvio.Dims("finding")),
		MetricFindingFound:              argvio.NewCounter(MetricFindingFound, argvio.Dims("finding", "severity")),
		MetricFindingResults:            argvio.NewCounter(MetricFindingResults, argvio.Dims("status")),
		MetricCheckCostWeight:           argvio.NewCounter(MetricCheckCostWeight, argvio.Dims("weight")),
		MetricShortCircuit:              argvio.NewCounter(MetricShortCircuit, argvio.Dims("check", "outcome")),
		MetricShortCircuitSavedRequests: argvio.NewCounter(MetricShortCircuitSavedRequests, argvio.Dims("check")),
		MetricBudgetExcluded:            argvio.NewCounter(MetricBudgetExcluded, argvio.Dims("check")),
	}
	values = map[string]*argvio.Value{
		MetricFindings:      argvio.NewValue(MetricFindings, argvio.Dims("severity"), argvio.WithUnit(argvio.UnitCount)),
		MetricCheckRequests: argvio.NewValue(MetricCheckRequests, argvio.Dims("check"), argvio.WithUnit(argvio.UnitCount)),
	}
	durations = map[string]*argvio.Duration{
		MetricCheckDuration:         argvio.NewDuration(MetricCheckDuration, argvio.Dims("check")),
		MetricShortCircuitSavedTime: argvio.NewDuration(MetricShortCircuitSavedTime, argvio.Dims("check")),
	}
)

type argvioSink struct{ ctx context.Context }

func (s argvioSink) add(name string, n int64, dims ...string) {
	counters[name].Add(s.ctx, n, dims...)
}

func (s argvioSink) value(name string, v float64, dims ...string) {
	values[name].Record(s.ctx, v, dims...)
}

func (s argvioSink) duration(name string, d time.Duration, dims ...string) {
	durations[name].Record(s.ctx, d, dims...)
}

func (s argvioSink) step(step argvio.Step) {
	argvio.Default().RecordStep(s.ctx, step)
}

func (s argvioSink) feature(name string) {
	if c := argvio.Default(); c != nil {
		c.RecordFeatureActivated(s.ctx, name)
	}
}
