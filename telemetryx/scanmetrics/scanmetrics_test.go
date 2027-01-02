package scanmetrics

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cerberauth/harnessx"
	"github.com/getargvio/argvio-go"
	"gopkg.in/yaml.v3"

	"github.com/cerberauth/x/reportx/harnessreport"
)

type fakeSink struct {
	mu       sync.Mutex
	counts   map[string]int64
	values   map[string]float64
	features []string
	steps    []argvio.Step
}

func newFakeSink() *fakeSink {
	return &fakeSink{counts: map[string]int64{}, values: map[string]float64{}}
}

func key(name string, dims []string) string {
	return name + "{" + strings.Join(dims, ",") + "}"
}

func (s *fakeSink) add(name string, n int64, dims ...string) {
	s.mu.Lock()
	s.counts[key(name, dims)] += n
	s.mu.Unlock()
}

func (s *fakeSink) value(name string, v float64, dims ...string) {
	s.mu.Lock()
	s.values[key(name, dims)] = v
	s.mu.Unlock()
}

func (s *fakeSink) duration(name string, d time.Duration, dims ...string) {
	s.add(name, int64(d), dims...)
}

func (s *fakeSink) feature(name string) {
	s.features = append(s.features, name)
}

func (s *fakeSink) step(step argvio.Step) {
	s.steps = append(s.steps, step)
}

func newReporter(cfg Config) (*Reporter, *fakeSink) {
	r := New(context.Background(), cfg)
	sink := newFakeSink()
	r.out = sink
	return r, sink
}

func TestIdentifier(t *testing.T) {
	tests := map[string]string{
		"kidinjection (path)":     "kidinjection-path",
		"no_verification":         "no_verification",
		"cache-deception":         "cache-deception",
		"  Weird  ID!! ":          "weird-id",
		"---":                     "other",
		"":                        "other",
		"a.b":                     "a.b",
		string(make([]byte, 100)): "other",
	}
	for in, want := range tests {
		if got := Identifier(in); got != want {
			t.Errorf("Identifier(%q) = %q, want %q", in, got, want)
		}
	}
	if long := Identifier(strings.Repeat("abcdefghij", 10)); len(long) > 64 {
		t.Errorf("expected at most 64 bytes, got %d", len(long))
	}
}

var (
	critical = harnessx.Finding{ID: "jwt-alg-none", CVSSScore: 9.3}
	high     = harnessx.Finding{ID: "jwt-weak-secret", CVSSScore: 7.5}
	medium   = harnessx.Finding{ID: "cors", CVSSScore: 5}
)

func testChecks() []harnessx.Check {
	return []harnessx.Check{
		{ID: "algnone", Findings: []harnessx.Finding{critical}, Cost: harnessx.Cost{Requests: 3, Weight: harnessx.WeightLight}},
		{ID: "secret", Findings: []harnessx.Finding{high}},
		{ID: "baseline"},
		{ID: "passing", Findings: []harnessx.Finding{medium}, Cost: harnessx.Cost{Weight: harnessx.WeightHeavy}},
	}
}

func TestOutcome(t *testing.T) {
	r, _ := newReporter(Config{})
	chk := harnessx.Check{Findings: []harnessx.Finding{high}}
	obs := []harnessx.Observation{{Title: "a"}, {Title: "b"}}
	tests := []struct {
		name     string
		result   harnessx.Result
		status   string
		findings int
	}{
		{"passed", harnessx.Result{}, StatusPassed, 0},
		{"informational only", harnessx.Result{Observations: []harnessx.Observation{{Informational: true}}}, StatusPassed, 0},
		{"observations", harnessx.Result{Observations: obs}, StatusVulnerable, 2},
		{"vulnerable result", harnessx.Result{Data: harnessreport.Result{Vulnerable: true}}, StatusVulnerable, 1},
		{"wrapped result counted once", harnessreport.Result{Vulnerable: true}.HarnessResult(), StatusVulnerable, 1},
		{"not vulnerable result", harnessx.Result{Data: harnessreport.Result{}}, StatusPassed, 0},
		{"error wins", harnessx.Result{Err: errors.New("x"), Observations: obs}, StatusError, 0},
		{"result error", harnessx.Result{Data: harnessreport.Result{Err: errors.New("x"), Vulnerable: true}}, StatusError, 0},
		{"skipped", harnessx.Result{Skipped: true}, StatusSkipped, 0},
		{"result skipped", harnessx.Result{Data: harnessreport.Result{Skipped: true}}, StatusSkipped, 0},
	}
	for _, tt := range tests {
		status, counts := r.outcome(chk, tt.result)
		n := 0
		for _, c := range counts {
			n += c
		}
		if status != tt.status || n != tt.findings {
			t.Errorf("%s: got (%s, %d), want (%s, %d)", tt.name, status, n, tt.status, tt.findings)
		}
	}
}

func TestReporter_CountsFindingsBySeverityPerScan(t *testing.T) {
	r, sink := newReporter(Config{Checks: testChecks(), BaselineCheckID: "baseline"})
	r.OnScanStart(harnessx.Target{}, 3)
	r.OnCheckComplete(harnessx.Result{CheckID: "algnone", Observations: []harnessx.Observation{{FindingID: critical.ID}, {FindingID: critical.ID}}})
	r.OnCheckComplete(harnessx.Result{CheckID: "secret", Data: harnessreport.Result{Vulnerable: true}})
	r.OnCheckComplete(harnessx.Result{CheckID: "unknown", Observations: []harnessx.Observation{{}}})
	r.OnCheckComplete(harnessx.Result{CheckID: "baseline", Observations: []harnessx.Observation{{}}})
	r.OnCheckComplete(harnessx.Result{CheckID: "passing"})
	r.OnScanComplete(harnessx.ScanSummary{})

	for sev, n := range map[string]float64{"critical": 2, "high": 1, "info": 0} {
		if got := sink.values[key(MetricFindings, []string{sev})]; got != n {
			t.Errorf("%s: got %v findings, want %v", sev, got, n)
		}
	}
	if got := sink.counts[key(MetricVulnerable, []string{"algnone", "critical"})]; got != 1 {
		t.Errorf("scan.vulnerable algnone: got %d", got)
	}
	if got := sink.counts[key(MetricChecks, []string{StatusPassed})]; got != 1 {
		t.Errorf("scan.checks passed: got %d", got)
	}

	r.OnScanStart(harnessx.Target{}, 1)
	if len(r.bySeverity) != 0 {
		t.Error("expected each scan to start from zero")
	}
}

func TestReporter_FindingMetrics(t *testing.T) {
	r, sink := newReporter(Config{Checks: testChecks()})
	r.OnCheckComplete(harnessx.Result{
		CheckID:      "algnone",
		Requests:     4,
		Observations: []harnessx.Observation{{FindingID: critical.ID}},
		Findings:     []harnessx.FindingResult{{FindingID: critical.ID, Status: harnessx.FindingFound}},
	})
	r.OnCheckComplete(harnessx.Result{
		CheckID:  "passing",
		Requests: 2,
		Findings: []harnessx.FindingResult{{FindingID: medium.ID, Status: harnessx.FindingClean}},
	})
	r.OnCheckComplete(harnessx.Result{
		CheckID: "secret", Skipped: true, SkipReason: harnessx.SkipReasonOverBudget,
		Findings: []harnessx.FindingResult{{FindingID: high.ID, Status: harnessx.FindingNotTested, Reason: harnessx.NotTestedOverBudget}},
	})
	r.OnScanComplete(harnessx.ScanSummary{
		Budget:       10,
		ShortCircuit: harnessx.ShortCircuitShadow,
		Coverage:     []harnessx.FindingCoverage{{Finding: harnessx.Finding{ID: "filtered"}, Status: harnessx.FindingNotTested, Reason: harnessx.NotTestedFiltered}},
	})

	want := map[string]int64{
		key(MetricFindingTested, []string{"jwt-alg-none"}):                  1,
		key(MetricFindingTested, []string{"cors"}):                          1,
		key(MetricFindingFound, []string{"jwt-alg-none", "critical"}):       1,
		key(MetricFindingResults, []string{"found"}):                        1,
		key(MetricFindingResults, []string{"clean"}):                        1,
		key(MetricFindingResults, []string{"over-budget"}):                  1,
		key(MetricFindingResults, []string{"skipped"}):                      1,
		key(MetricCheckCostWeight, []string{"light"}):                       1,
		key(MetricCheckCostWeight, []string{"heavy"}):                       1,
		key(MetricBudgetExcluded, []string{"secret"}):                       1,
		key(MetricFindingTested, []string{"jwt-weak-secret"}):               0,
		key(MetricCheckCostWeight, []string{string(harnessx.WeightMedium)}): 0,
	}
	for k, n := range want {
		if sink.counts[k] != n {
			t.Errorf("%s: got %d, want %d", k, sink.counts[k], n)
		}
	}
	if sink.values[key(MetricCheckRequests, []string{"algnone"})] != 4 {
		t.Errorf("check requests: got %v", sink.values)
	}
	if fmt.Sprint(sink.features) != "[scan.short-circuit-shadow scan.budget]" {
		t.Errorf("features: got %v", sink.features)
	}
}

func TestReporter_ShortCircuitMetrics(t *testing.T) {
	r, sink := newReporter(Config{Checks: testChecks()})
	r.OnCheckComplete(harnessx.Result{CheckID: "algnone", Skipped: true, CoveredBy: "x", ShortCircuit: harnessx.ShortCircuitSkipped})
	r.OnCheckComplete(harnessx.Result{CheckID: "secret", Requests: 5, Duration: time.Second, ShortCircuit: harnessx.ShortCircuitWouldSkip})
	r.OnCheckComplete(harnessx.Result{CheckID: "passing", Requests: 2, ShortCircuit: harnessx.ShortCircuitWouldSkipMissed})

	want := map[string]int64{
		key(MetricShortCircuit, []string{"algnone", "skipped"}):           1,
		key(MetricShortCircuitSavedRequests, []string{"algnone"}):         3,
		key(MetricShortCircuit, []string{"secret", "would-skip"}):         1,
		key(MetricShortCircuitSavedRequests, []string{"secret"}):          5,
		key(MetricShortCircuitSavedTime, []string{"secret"}):              int64(time.Second),
		key(MetricShortCircuit, []string{"passing", "would-skip"}):        1,
		key(MetricShortCircuit, []string{"passing", "would-skip-missed"}): 1,
	}
	for k, n := range want {
		if sink.counts[k] != n {
			t.Errorf("%s: got %d, want %d", k, sink.counts[k], n)
		}
	}
}

func TestReporter_NoClientIsANoOp(t *testing.T) {
	r := New(context.Background(), Config{Checks: testChecks()})
	r.OnCheckComplete(harnessx.Result{CheckID: "algnone", Findings: []harnessx.FindingResult{{FindingID: critical.ID, Status: harnessx.FindingFound}}})
	r.OnScanComplete(harnessx.ScanSummary{ShortCircuit: harnessx.ShortCircuitOn})
}

var _ harnessx.Reporter = (*Reporter)(nil)

type customFinding struct{}

func TestReporter_CustomFindings(t *testing.T) {
	r, _ := newReporter(Config{
		Checks: []harnessx.Check{{ID: "cors", Findings: []harnessx.Finding{medium}}},
		CountFindings: func(res harnessx.Result) (int, bool) {
			_, ok := res.Data.(*customFinding)
			return 1, ok
		},
	})
	r.OnScanStart(harnessx.Target{}, 1)
	r.OnCheckComplete(harnessx.Result{CheckID: "cors", Data: &customFinding{}})
	r.OnCheckComplete(harnessx.Result{CheckID: "cors"})
	r.OnCheckComplete(harnessx.Result{CheckID: "cors", Data: &customFinding{}, Err: errors.New("x")})
	if r.bySeverity["medium"] != 1 {
		t.Errorf("expected 1 medium finding, got %d", r.bySeverity["medium"])
	}
}

func TestWriteCatalog(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCatalog(&buf); err != nil {
		t.Fatal(err)
	}
	var entries []map[string]any
	if err := yaml.Unmarshal(buf.Bytes(), &entries); err != nil {
		t.Fatalf("not valid YAML: %v\n%s", err, buf.String())
	}
	names := map[string]bool{}
	for _, e := range entries {
		names[e["name"].(string)] = true
		if dims, ok := e["dims"].([]any); ok && len(dims) > 3 {
			t.Errorf("%s: more than 3 dims", e["name"])
		}
	}
	for _, n := range []string{MetricFindingTested, MetricShortCircuit, "scan.finding-hit-rate", "scan.short-circuit-miss-rate", MetricBudgetExcluded} {
		if !names[n] {
			t.Errorf("catalog lacks %s", n)
		}
	}
}
