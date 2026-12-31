package harnessreport_test

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/reportx/format"
	"github.com/cerberauth/x/reportx/harnessreport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReporter_Confidence(t *testing.T) {
	run := func(result harnessx.Result) func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
		return func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
			return result, nil
		}
	}
	checks := []harnessx.Check{
		{
			ID:         "observed",
			Name:       "Observed",
			Confidence: harnessx.ConfidenceFirm,
			Findings:   []harnessx.Finding{{ID: "o", CVSSScore: 5}},
			Run:        run(harnessx.Result{Observations: []harnessx.Observation{{Title: "from-observation"}}}),
		},
		{
			ID:         "default",
			Name:       "From default",
			Confidence: harnessx.ConfidenceTentative,
			Findings:   []harnessx.Finding{{ID: "a", CVSSScore: 5}},
			Run:        run(harnessreport.Result{Name: "from-result", Vulnerable: true}.HarnessResult()),
		},
		{
			ID:         "raised",
			Name:       "Raised",
			Confidence: harnessx.ConfidenceTentative,
			Findings:   []harnessx.Finding{{ID: "b", CVSSScore: 5}},
			Run:        run(harnessreport.Result{Name: "overridden", Vulnerable: true, Confidence: harnessx.ConfidenceConfirmed}.HarnessResult()),
		},
		{
			ID:         "clean",
			Confidence: harnessx.ConfidenceFirm,
			Findings:   []harnessx.Finding{{ID: "c", Name: "Clean"}},
			Run:        run(harnessx.Result{}),
		},
	}

	stdout := os.Stdout
	terminal, err := os.CreateTemp(t.TempDir(), "stdout")
	require.NoError(t, err)
	os.Stdout = terminal
	defer func() { os.Stdout = stdout }()

	var file bytes.Buffer
	var report *reportx.Report
	reporter := harnessreport.New(context.Background(), harnessreport.Config{
		ToolName:      "test",
		Checks:        checks,
		MinConfidence: reportx.ConfidenceFirm,
		Sinks: []harnessreport.Sink{
			{Formatter: wrapped{format.NewTerminalFormatterNoColor()}, Writer: os.Stdout},
			{Formatter: capture{&report}, Writer: &file},
		},
	})
	e := harnessx.New(harnessx.WithReporters(reporter))
	require.NoError(t, e.Register(checks...))
	_, err = e.Run(context.Background(), harnessx.Target{URL: "http://example.com"})
	require.NoError(t, err)
	require.NoError(t, reporter.Err())
	os.Stdout = stdout

	got := map[string]reportx.Confidence{}
	for _, f := range report.Findings {
		got[f.Title] = f.Confidence
	}
	assert.Equal(t, map[string]reportx.Confidence{
		"from-observation": reportx.ConfidenceFirm,
		"from-result":      reportx.ConfidenceTentative,
		"overridden":       reportx.ConfidenceConfirmed,
		"Clean":            "",
	}, got)

	shown, err := os.ReadFile(terminal.Name())
	require.NoError(t, err)
	assert.Contains(t, string(shown), "from-observation")
	assert.Contains(t, string(shown), "overridden")
	assert.NotContains(t, string(shown), "from-result")
	assert.Contains(t, string(shown), "1 finding below firm confidence hidden, show with --min-confidence tentative")
}

type capture struct{ report **reportx.Report }

func (c capture) Format(r *reportx.Report) ([]byte, error) { *c.report = r; return nil, nil }
func (capture) MediaType() string                          { return "application/json" }
func (capture) FileExtension() string                      { return ".txt" }

type wrapped struct{ reportx.Formatter }
