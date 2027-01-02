package harnessreport

import (
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx/evidence"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFindingsCarryTheirExchanges(t *testing.T) {
	exchange := &harnessx.Exchange{Method: "GET", URL: "https://example.com/a", StatusCode: 200}
	baseline := &harnessx.Exchange{Method: "GET", URL: "https://example.com/b", StatusCode: 403}

	fromObservation := findingFromObservation(harnessx.Observation{Title: "o", Evidence: "why", Exchange: exchange, Baseline: baseline}, harnessx.Finding{})
	pr := Result{Name: "r", Vulnerable: true, Status: 200, Exchange: exchange, Baseline: baseline}
	fromResult := findingFromResult(resolvedResult{Result: pr}, "https://example.com")

	for _, ev := range []any{fromObservation.Evidence, fromResult.Evidence} {
		got, ok := ev.(*evidence.HTTPEvidence)
		require.True(t, ok)
		assert.Equal(t, "https://example.com/a", got.RequestURL)
		assert.Equal(t, 403, got.Baseline.ResponseStatus)
	}
	assert.Same(t, exchange, pr.HarnessResult().Observations[0].Exchange)
	assert.Same(t, baseline, pr.HarnessResult().Observations[0].Baseline)
}
