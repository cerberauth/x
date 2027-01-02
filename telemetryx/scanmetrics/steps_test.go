package scanmetrics

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cerberauth/harnessx"
	"github.com/getargvio/argvio-go"

	"github.com/cerberauth/x/reportx/harnessreport"
	"github.com/cerberauth/x/telemetryx/internal/commandend"
)

var resources = []harnessx.Resource{{ID: "secret-a"}, {ID: "secret-b"}, {ID: "secret-c"}}

var load = harnessx.Check{ID: "_load", Scope: harnessx.ScopeGlobal, Run: func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
	return harnessx.Result{Resources: resources}, nil
}}

func perResource(id harnessx.CheckID, run func(harnessx.Resource) (harnessx.Result, error)) harnessx.Check {
	return harnessx.Check{
		ID: id, Scope: harnessx.ScopePerResource, DependsOn: []harnessx.CheckID{load.ID},
		Findings: []harnessx.Finding{critical, medium},
		RunResource: func(_ context.Context, _ harnessx.Target, res harnessx.Resource, _ harnessx.ResultStore) (harnessx.Result, error) {
			return run(res)
		},
	}
}

func stepChecks() []harnessx.Check {
	return []harnessx.Check{
		perResource("jwt.mixed", func(res harnessx.Resource) (harnessx.Result, error) {
			time.Sleep(5 * time.Millisecond)
			if res.ID != "secret-b" {
				return harnessx.Result{}, nil
			}
			return harnessx.Result{Observations: []harnessx.Observation{{FindingID: critical.ID, Title: "secret-title"}}}, nil
		}),
		perResource("fails", func(res harnessx.Resource) (harnessx.Result, error) {
			if res.ID == "secret-a" {
				return harnessx.Result{}, errors.New("dial secret.example: refused")
			}
			return harnessx.Result{}, nil
		}),
		perResource("skips", func(harnessx.Resource) (harnessx.Result, error) {
			return harnessx.Result{Skipped: true, SkipReason: "identity secret-name not configured"}, nil
		}),
		perResource("reported", func(harnessx.Resource) (harnessx.Result, error) {
			return harnessx.Result{Data: harnessreport.Result{Vulnerable: true, FindingID: medium.ID, Payload: "secret-payload"}}, nil
		}),
	}
}

func runScan(t *testing.T, ctx context.Context, cfg Config) *fakeSink {
	t.Helper()
	r, sink := newReporter(cfg)
	r.ctx = ctx
	_, err := harnessx.New().RunScenario(ctx, harnessx.Target{URL: "https://secret.example"},
		harnessx.Scenario{Checks: append([]harnessx.Check{load}, cfg.Checks...), Reporters: []harnessx.Reporter{r}})
	if err != nil {
		t.Fatal(err)
	}
	return sink
}

func comparable(t *testing.T, steps []argvio.Step) map[string]argvio.Step {
	t.Helper()
	got := map[string]argvio.Step{}
	for _, s := range steps {
		if _, ok := got[s.Name]; ok {
			t.Errorf("%s: recorded more than once", s.Name)
		}
		if s.Start.IsZero() || s.Duration < 0 {
			t.Errorf("%s: start %v, duration %v", s.Name, s.Start, s.Duration)
		}
		s.Start, s.Duration = time.Time{}, 0
		if len(s.Findings) == 0 {
			s.Findings = nil
		}
		if len(s.CleanFindings) == 0 {
			s.CleanFindings = nil
		}
		got[s.Name] = s
	}
	return got
}

func assertSteps(t *testing.T, got []argvio.Step, want ...argvio.Step) {
	t.Helper()
	byName := comparable(t, got)
	if len(got) != len(want) {
		t.Errorf("got %d steps, want %d", len(got), len(want))
	}
	for _, w := range want {
		if g := byName[w.Name]; !reflect.DeepEqual(g, w) {
			t.Errorf("%s = %+v, want %+v", w.Name, g, w)
		}
	}
}

func wantSteps(scans int) []argvio.Step {
	both := []string{"cors", "jwt-alg-none"}
	return []argvio.Step{
		{Name: "jwt.mixed", Status: argvio.StepOK, Runs: 3 * scans, Findings: []string{"jwt-alg-none"}, CleanFindings: []string{"cors"}},
		{Name: "fails", Status: argvio.StepError, Reason: "refused", Runs: 3 * scans, FailedRuns: scans, CleanFindings: both},
		{Name: "skips", Status: argvio.StepSkipped, Reason: "not-applicable"},
		{Name: "reported", Status: argvio.StepOK, Runs: 3 * scans, Findings: []string{"cors"}, CleanFindings: []string{"jwt-alg-none"}},
	}
}

func stepConfig() Config {
	return Config{Checks: stepChecks(), ErrorReason: func(error) string { return "refused" }}
}

func TestReporter_RecordsEachCheckAsOneStep(t *testing.T) {
	sink := runScan(t, context.Background(), stepConfig())

	assertSteps(t, sink.steps, wantSteps(1)...)
	for _, s := range sink.steps {
		if s.Name == "jwt.mixed" && s.Duration < 5*time.Millisecond {
			t.Errorf("jwt.mixed lasted %v, want at least 5ms", s.Duration)
		}
	}
	if dump := fmt.Sprintf("%+v", sink.steps); strings.Contains(dump, "secret") {
		t.Errorf("free text reached a step: %s", dump)
	}
}

func TestReporter_MergesTheScansOfOneCommand(t *testing.T) {
	commandend.SetInstrumented(true)
	t.Cleanup(func() { commandend.SetInstrumented(false) })

	first := runScan(t, context.Background(), stepConfig())
	second := runScan(t, context.Background(), stepConfig())
	if n := len(first.steps) + len(second.steps); n != 0 {
		t.Fatalf("%d steps recorded before the command ended", n)
	}
	commandend.Run()

	assertSteps(t, second.steps, wantSteps(2)...)

	commandend.Run()
	if len(second.steps) != 4 {
		t.Errorf("steps recorded again: %d", len(second.steps))
	}
}

func TestReporter_RecordsNoStepsInAService(t *testing.T) {
	ctx := argvio.ContextWithService(context.Background(), &argvio.Service{})
	if sink := runScan(t, ctx, stepConfig()); len(sink.steps) != 0 {
		t.Errorf("got %d steps in a service", len(sink.steps))
	}
}

func TestReporter_RecordsCanceledChecks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	checks := []harnessx.Check{{ID: "late", Findings: []harnessx.Finding{medium}, Run: func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
		return harnessx.Result{}, nil
	}}}
	r, sink := newReporter(Config{Checks: checks})
	_, err := harnessx.New().RunScenario(ctx, harnessx.Target{}, harnessx.Scenario{Checks: checks, Reporters: []harnessx.Reporter{r}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}

	assertSteps(t, sink.steps, argvio.Step{Name: "late", Status: argvio.StepSkipped, Reason: "canceled"})
}

func TestReporter_LeavesTheBaselineOutOfSteps(t *testing.T) {
	r, sink := newReporter(Config{BaselineCheckID: "baseline"})
	r.OnCheckComplete(harnessx.Result{CheckID: "baseline"})
	r.OnScanComplete(harnessx.ScanSummary{})

	assertSteps(t, sink.steps)
}

func TestReporter_ListsAFindingOnce(t *testing.T) {
	check := harnessx.Check{ID: "one", Findings: []harnessx.Finding{medium}}
	r, sink := newReporter(Config{Checks: []harnessx.Check{check}})
	r.OnCheckComplete(harnessx.Result{
		CheckID:  check.ID,
		Findings: []harnessx.FindingResult{{FindingID: medium.ID, Status: harnessx.FindingFound}},
		Data:     harnessreport.Result{Vulnerable: true, FindingID: medium.ID},
	})
	r.OnScanComplete(harnessx.ScanSummary{})

	assertSteps(t, sink.steps, argvio.Step{Name: "one", Status: argvio.StepOK, Runs: 1, Findings: []string{"cors"}})
}

type netTimeout struct{}

func (netTimeout) Error() string   { return "secret.example: i/o timeout" }
func (netTimeout) Temporary() bool { return false }
func (netTimeout) Timeout() bool   { return true }

func TestStepReasons(t *testing.T) {
	r, _ := newReporter(Config{})
	for _, c := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("get: %w", context.DeadlineExceeded), "timeout"},
		{netTimeout{}, "timeout"},
		{context.Canceled, "canceled"},
		{errors.New("secret.example"), ""},
		{nil, ""},
	} {
		if got := r.errorReason(c.err); got != c.want {
			t.Errorf("errorReason(%v) = %q, want %q", c.err, got, c.want)
		}
	}
	for want, result := range map[string]harnessx.Result{
		"over-budget":    {SkipReason: harnessx.SkipReasonOverBudget},
		"covered":        {SkipReason: "covered by x", CoveredBy: "x"},
		"canceled":       {Findings: []harnessx.FindingResult{{Reason: harnessx.NotTestedCancelled}}},
		"not-applicable": {SkipReason: "no cookies"},
	} {
		if got := skipReason(result); got != want {
			t.Errorf("skipReason(%+v) = %q, want %q", result, got, want)
		}
	}
}
