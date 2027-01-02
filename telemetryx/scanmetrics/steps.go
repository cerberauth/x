package scanmetrics

import (
	"cmp"
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/cerberauth/harnessx"
	"github.com/getargvio/argvio-go"

	"github.com/cerberauth/x/reportx/harnessreport"
	"github.com/cerberauth/x/telemetryx/internal/commandend"
)

const (
	reasonTimeout       = "timeout"
	reasonCanceled      = "canceled"
	reasonCovered       = "covered"
	reasonOverBudget    = "over-budget"
	reasonNotApplicable = "not-applicable"
)

var skipReasons = []string{reasonNotApplicable, reasonCovered, reasonOverBudget, reasonCanceled}

type checkStep struct {
	start, end, skipped    time.Time
	runs, failed, requests int

	errorReason, skipReason string

	found, clean []string
}

func (s *checkStep) merge(o checkStep) {
	s.start = earliest(s.start, o.start)
	s.skipped = earliest(s.skipped, o.skipped)
	if o.end.After(s.end) {
		s.end = o.end
	}
	s.runs += o.runs
	s.failed += o.failed
	s.requests += o.requests
	s.errorReason = cmp.Or(s.errorReason, o.errorReason)
	if slices.Index(skipReasons, o.skipReason) > slices.Index(skipReasons, s.skipReason) {
		s.skipReason = o.skipReason
	}
	s.found = unique(append(s.found, o.found...))
	s.clean = unique(append(s.clean, o.clean...))
}

func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

func unique(ids []string) []string {
	slices.Sort(ids)
	return slices.Compact(ids)
}

func (s *checkStep) build(name string) argvio.Step {
	step := argvio.Step{
		Name:       name,
		Status:     argvio.StepOK,
		Start:      s.start,
		Duration:   s.end.Sub(s.start),
		Runs:       s.runs,
		FailedRuns: s.failed,
		Requests:   s.requests,
		Findings:   s.found,
	}
	step.CleanFindings = slices.DeleteFunc(slices.Clone(s.clean), func(id string) bool {
		return slices.Contains(s.found, id)
	})
	switch {
	case s.failed > 0:
		step.Status, step.Reason = argvio.StepError, s.errorReason
	case s.runs == 0:
		step.Status, step.Reason = argvio.StepSkipped, s.skipReason
		step.Start, step.Duration = s.skipped, 0
	}
	return step
}

type stepSet map[string]*checkStep

func (set stepSet) add(name string, s checkStep) {
	have, ok := set[name]
	if !ok {
		have = &checkStep{}
		set[name] = have
	}
	have.merge(s)
}

func (set stepSet) emit(out sink) {
	steps := make([]argvio.Step, 0, len(set))
	for name, s := range set {
		steps = append(steps, s.build(name))
	}
	slices.SortFunc(steps, func(a, b argvio.Step) int {
		return cmp.Or(a.Start.Compare(b.Start), cmp.Compare(a.Name, b.Name))
	})
	for _, s := range steps {
		out.step(s)
	}
}

var commandSteps struct {
	sync.Mutex
	set stepSet
	out sink
}

func init() { commandend.Register(flushSteps) }

func recordSteps(out sink, set stepSet) {
	commandSteps.Lock()
	if commandSteps.set == nil {
		commandSteps.set = stepSet{}
	}
	for name, s := range set {
		commandSteps.set.add(name, *s)
	}
	commandSteps.out = out
	commandSteps.Unlock()

	if !commandend.Instrumented() {
		flushSteps()
	}
}

func flushSteps() {
	commandSteps.Lock()
	set, out := commandSteps.set, commandSteps.out
	commandSteps.set, commandSteps.out = nil, nil
	commandSteps.Unlock()

	if out != nil {
		set.emit(out)
	}
}

func (r *Reporter) addToStep(check harnessx.Check, status string, result harnessx.Result) {
	now := time.Now()
	s := checkStep{requests: result.Requests}
	pr, hasPR := harnessx.DataAs[harnessreport.Result](result)

	switch status {
	case StatusSkipped:
		s.skipped, s.skipReason = now, skipReason(result)
	case StatusError:
		s.failed, s.errorReason = 1, r.errorReason(cmp.Or(result.Err, pr.Err))
		fallthrough
	default:
		s.start, s.end, s.runs = now.Add(-result.Duration), now, 1
	}

	s.addFindings(result.Findings)
	if status == StatusVulnerable && hasPR && pr.Vulnerable {
		if f := findingOf(check, pr.FindingID); f.ID != "" {
			s.found = append(s.found, Identifier(string(f.ID)))
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.steps.add(Identifier(string(result.CheckID)), s)
}

func (s *checkStep) addFindings(results []harnessx.FindingResult) {
	for _, fr := range results {
		switch fr.Status {
		case harnessx.FindingFound:
			s.found = append(s.found, Identifier(string(fr.FindingID)))
		case harnessx.FindingClean:
			s.clean = append(s.clean, Identifier(string(fr.FindingID)))
		}
	}
}

func (r *Reporter) completeSteps() {
	r.mu.Lock()
	set := r.steps
	r.steps = stepSet{}
	r.mu.Unlock()

	if len(set) == 0 || argvio.ServiceFromContext(r.ctx) != nil {
		return
	}
	recordSteps(r.out, set)
}

func (r *Reporter) errorReason(err error) string {
	if err == nil {
		return ""
	}
	if r.cfg.ErrorReason != nil {
		return r.cfg.ErrorReason(err)
	}
	var netErr net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return reasonCanceled
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return reasonTimeout
	}
	return ""
}

func skipReason(result harnessx.Result) string {
	switch {
	case result.CoveredBy != "":
		return reasonCovered
	case result.SkipReason == harnessx.SkipReasonOverBudget:
		return reasonOverBudget
	}
	for _, fr := range result.Findings {
		if fr.Reason == harnessx.NotTestedCancelled {
			return reasonCanceled
		}
	}
	return reasonNotApplicable
}
