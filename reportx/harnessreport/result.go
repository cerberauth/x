package harnessreport

import "github.com/cerberauth/harnessx"

// Result is a single check's outcome from a harnessx-based vulnerability scan.
// FindingID names the finding type it reports; it defaults to the check's
// only finding. Its classification comes from the check's finding.
type Result struct {
	Name       string
	Payload    string // the crafted value used for this check attempt
	Status     int
	Vulnerable bool
	Err        error
	Skipped    bool
	SkipReason string
	Extra      string
	FindingID  harnessx.FindingID
	// Confidence overrides the check's default for this result.
	Confidence harnessx.Confidence
	// Exchange is the decisive request and response, and Baseline the one it
	// was compared to.
	Exchange *harnessx.Exchange
	Baseline *harnessx.Exchange
}

// HarnessResult returns pr as the Data of a harnessx.Result, with an
// observation of its finding when it is vulnerable, so the scan's per-finding
// results and coverage see it.
func (pr Result) HarnessResult() harnessx.Result {
	r := harnessx.Result{Data: pr, Err: pr.Err, Skipped: pr.Skipped, SkipReason: pr.SkipReason}
	if pr.Vulnerable {
		r.Observations = []harnessx.Observation{{FindingID: pr.FindingID, Title: pr.Name, Description: pr.Extra, Confidence: pr.Confidence, Exchange: pr.Exchange, Baseline: pr.Baseline}}
	}
	return r
}
