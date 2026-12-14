package harnessreport_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/cerberauth/x/reportx/harnessreport"
)

type mockFormatter struct {
	report *reportx.Report
	err    error
}

func (f *mockFormatter) Format(r *reportx.Report) ([]byte, error) {
	f.report = r
	if f.err != nil {
		return nil, f.err
	}
	return []byte("mocked formatted report"), nil
}

func (f *mockFormatter) MediaType() string     { return "text/plain" }
func (f *mockFormatter) FileExtension() string { return "txt" }

type errWriter struct{}

func (errWriter) Write(p []byte) (n int, err error) {
	return 0, errors.New("write error")
}

func TestReporter_StampsCheckDefMetadata(t *testing.T) {
	var buf bytes.Buffer
	mFormatter := &mockFormatter{}

	r := harnessreport.New(context.Background(), harnessreport.Config{
		ToolName:    "my-tool",
		ToolVersion: "1.0.0",
		Title:       "my-report",
		Sinks:       []harnessreport.Sink{{Formatter: mFormatter, Writer: &buf}},
		Checks: []harnessx.Check{{
			ID:   "alg_none",
			Name: "Algorithm None",
			Findings: []harnessx.Finding{{
				ID:          "jwt-alg-none",
				Description: "alg=none accepted",
				Link:        "https://example.com/alg-none",
				CVSSVector:  "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
				CVSSScore:   9.3,
				CWEID:       "CWE-345",
				OWASP:       "API2:2023",
				CAPECID:     "CAPEC-31",
				Tags:        []string{"jwt", "auth-bypass"},
			}},
		}},
	})

	r.OnScanStart(harnessx.Target{URL: "http://target.example"}, 1)
	r.OnCheckComplete(harnessx.Result{
		CheckID: "alg_none",
		Data: harnessreport.Result{
			Payload:    "eyJhbGciOiJub25lIn0...",
			Status:     200,
			Vulnerable: true,
		},
	})
	r.OnScanComplete(harnessx.ScanSummary{})

	require.NoError(t, r.Err())
	require.NotNil(t, mFormatter.report)
	require.Len(t, mFormatter.report.Findings, 1)

	f := mFormatter.report.Findings[0]
	assert.Equal(t, "Algorithm None", f.ID)
	assert.Equal(t, "alg=none accepted", f.Description)
	assert.Equal(t, "http://target.example", f.URL)
	assert.Equal(t, []string{"https://example.com/alg-none"}, f.References)
	assert.Equal(t, "CWE-345", f.CWEID)
	assert.Equal(t, "API2:2023", f.OwaspTop10)
	assert.Equal(t, 9.3, f.CVSS40Score)
	assert.Equal(t, []string{"jwt", "auth-bypass"}, f.Tags)
	assert.Equal(t, "CAPEC-31", f.CAPECID)
	assert.Equal(t, "jwt-alg-none", f.Extra["finding_id"])
	assert.Equal(t, "http://target.example", mFormatter.report.Target)
}

func TestReporter_BaselineCheckExcludedFromFindings(t *testing.T) {
	var buf bytes.Buffer
	mFormatter := &mockFormatter{}

	r := harnessreport.New(context.Background(), harnessreport.Config{
		ToolName:        "my-tool",
		ToolVersion:     "1.0.0",
		Title:           "my-report",
		Sinks:           []harnessreport.Sink{{Formatter: mFormatter, Writer: &buf}},
		BaselineCheckID: "baseline",
		Checks:          []harnessx.Check{{ID: "no_verification", Name: "no_verification"}},
	})

	r.OnScanStart(harnessx.Target{URL: "http://target.example"}, 2)
	r.OnCheckComplete(harnessx.Result{CheckID: "baseline", Data: 401})
	r.OnCheckComplete(harnessx.Result{
		CheckID: "no_verification",
		Data:    harnessreport.Result{Vulnerable: true},
	})
	r.OnScanComplete(harnessx.ScanSummary{})

	require.NoError(t, r.Err())
	require.Len(t, mFormatter.report.Findings, 1)
	assert.Equal(t, "no_verification", mFormatter.report.Findings[0].ID)
}

func TestReporter_SkippedCheckDoesNotNeedOnCheckStart(t *testing.T) {
	var buf bytes.Buffer
	mFormatter := &mockFormatter{}

	r := harnessreport.New(context.Background(), harnessreport.Config{
		ToolName:    "my-tool",
		ToolVersion: "1.0.0",
		Title:       "my-report",
		Sinks:       []harnessreport.Sink{{Formatter: mFormatter, Writer: &buf}},
		Checks:      []harnessx.Check{{ID: "hmac_confusion", Name: "HMAC Confusion"}},
	})

	// harnessx never calls OnCheckStart for skipped checks; the adapter
	// must recover the name/metadata from Checks alone.
	r.OnCheckComplete(harnessx.Result{
		CheckID:    "hmac_confusion",
		Skipped:    true,
		SkipReason: "no public key provided",
	})
	r.OnScanComplete(harnessx.ScanSummary{})

	require.NoError(t, r.Err())
	// A skipped check was not tested, so it is counted in the coverage
	// rather than reported as a finding.
	assert.Empty(t, mFormatter.report.Findings)
	assert.Equal(t, reportx.Coverage{Skipped: 1}, mFormatter.report.Coverage)
}

func TestReporter_ObservationsBecomeFindings(t *testing.T) {
	var buf bytes.Buffer
	mFormatter := &mockFormatter{}

	r := harnessreport.New(context.Background(), harnessreport.Config{
		ToolName:    "my-tool",
		ToolVersion: "1.0.0",
		Title:       "my-report",
		Sinks:       []harnessreport.Sink{{Formatter: mFormatter, Writer: &buf}},
		Checks: []harnessx.Check{{
			ID: "idor",
			Findings: []harnessx.Finding{{
				ID:        "bola",
				Link:      "https://example.com/idor",
				CWEID:     "CWE-639",
				OWASP:     "API1:2023",
				CVSSScore: 8.1,
				CAPECID:   "CAPEC-39",
				Tags:      []string{"idor"},
			}},
		}},
	})

	r.OnCheckComplete(harnessx.Result{
		CheckID: "idor",
		Observations: []harnessx.Observation{
			{
				Title:       "Resource 42 accessible cross-tenant",
				Description: "GET /resources/42 returned 200 for a different tenant's token",
				Evidence:    "HTTP/1.1 200 OK",
				Metadata:    map[string]string{"resource_id": "42"},
			},
		},
	})
	r.OnScanComplete(harnessx.ScanSummary{})

	require.NoError(t, r.Err())
	require.Len(t, mFormatter.report.Findings, 1)

	f := mFormatter.report.Findings[0]
	assert.Equal(t, "Resource 42 accessible cross-tenant", f.Title)
	assert.Equal(t, "GET /resources/42 returned 200 for a different tenant's token", f.Description)
	assert.Equal(t, "CWE-639", f.CWEID)
	assert.Equal(t, "API1:2023", f.OwaspTop10)
	assert.Equal(t, []string{"idor"}, f.Tags)
	assert.Equal(t, []string{"https://example.com/idor"}, f.References)
	assert.Equal(t, "CAPEC-39", f.CAPECID)
	assert.Equal(t, "bola", f.Extra["finding_id"])
	assert.Equal(t, "42", f.Extra["resource_id"])
	assert.False(t, f.Evidence.IsEmpty())
}

func TestReporter_ErrSurfacesWriterFailure(t *testing.T) {
	r := harnessreport.New(context.Background(), harnessreport.Config{
		ToolName:    "my-tool",
		ToolVersion: "1.0.0",
		Title:       "my-report",
		Sinks:       []harnessreport.Sink{{Formatter: &mockFormatter{}, Writer: errWriter{}}},
	})

	r.OnScanStart(harnessx.Target{}, 0)
	r.OnScanComplete(harnessx.ScanSummary{})

	assert.ErrorContains(t, r.Err(), "write error")
}

func TestReporter_RecordsScanErrorsAndCoverage(t *testing.T) {
	var buf bytes.Buffer
	mFormatter := &mockFormatter{}

	r := harnessreport.New(context.Background(), harnessreport.Config{
		ToolName: "my-tool",
		Sinks:    []harnessreport.Sink{{Formatter: mFormatter, Writer: &buf}},
	})

	r.OnScanStart(harnessx.Target{URL: "http://target.example"}, 4)
	r.OnCheckComplete(harnessx.Result{
		CheckID: "passed_check",
		Data:    harnessreport.Result{Name: "Passed"},
	})
	r.OnCheckComplete(harnessx.Result{
		CheckID:    "skipped_check",
		Skipped:    true,
		SkipReason: "not applicable",
	})
	r.OnCheckComplete(harnessx.Result{
		CheckID:    "timeout_check",
		ResourceID: "/users",
		Err:        errors.New("context deadline exceeded"),
	})
	// An error wins over a skip, so a failed check is never reported as skipped.
	r.OnCheckComplete(harnessx.Result{
		CheckID: "both_check",
		Skipped: true,
		Err:     errors.New("boom"),
	})
	r.OnScanComplete(harnessx.ScanSummary{})

	require.NoError(t, r.Err())
	require.NotNil(t, mFormatter.report)

	assert.Equal(t, reportx.Coverage{Run: 1, Skipped: 1, Errored: 2}, mFormatter.report.Coverage)
	assert.Equal(t, []reportx.ScanError{
		{CheckID: "timeout_check", Resource: "/users", Message: "context deadline exceeded"},
		{CheckID: "both_check", Message: "boom"},
	}, mFormatter.report.Errors)
}

func TestReporter_BaselineErrorIsRecorded(t *testing.T) {
	var buf bytes.Buffer
	mFormatter := &mockFormatter{}

	r := harnessreport.New(context.Background(), harnessreport.Config{
		Sinks:           []harnessreport.Sink{{Formatter: mFormatter, Writer: &buf}},
		BaselineCheckID: "baseline",
	})

	r.OnCheckComplete(harnessx.Result{CheckID: "baseline", Err: errors.New("unreachable")})
	r.OnScanComplete(harnessx.ScanSummary{})

	require.NoError(t, r.Err())
	assert.Empty(t, mFormatter.report.Findings)
	assert.Equal(t, 1, mFormatter.report.Coverage.Errored)
	require.Len(t, mFormatter.report.Errors, 1)
	assert.Equal(t, "baseline", mFormatter.report.Errors[0].CheckID)
}

func TestReporter_CleanFindingsFromCoverage(t *testing.T) {
	var buf bytes.Buffer
	mFormatter := &mockFormatter{}
	r := harnessreport.New(context.Background(), harnessreport.Config{
		ToolName: "my-tool",
		Sinks:    []harnessreport.Sink{{Formatter: mFormatter, Writer: &buf}},
	})
	r.OnScanComplete(harnessx.ScanSummary{Coverage: []harnessx.FindingCoverage{
		{Finding: harnessx.Finding{ID: "jwt-alg-none", Name: "JWT None Algorithm", CWEID: "CWE-345"}, Status: harnessx.FindingClean, Checks: []harnessx.CheckID{"jwt.alg_none"}},
		{Finding: harnessx.Finding{ID: "found"}, Status: harnessx.FindingFound},
		{Finding: harnessx.Finding{ID: "covered"}, Status: harnessx.FindingCovered},
		{Finding: harnessx.Finding{ID: "untested"}, Status: harnessx.FindingNotTested, Reason: harnessx.NotTestedOverBudget},
	}})

	require.NoError(t, r.Err())
	require.Len(t, mFormatter.report.Findings, 1)
	f := mFormatter.report.Findings[0]
	assert.Equal(t, "jwt-alg-none", f.ID)
	assert.Equal(t, "JWT None Algorithm", f.Title)
	assert.Equal(t, reportx.StatusMitigated, f.Status)
	assert.Equal(t, "jwt.alg_none", f.Extra["checks"])
}

func TestReporter_InformationalObservationIsNotClassified(t *testing.T) {
	var buf bytes.Buffer
	mFormatter := &mockFormatter{}
	r := harnessreport.New(context.Background(), harnessreport.Config{
		ToolName: "my-tool",
		Sinks:    []harnessreport.Sink{{Formatter: mFormatter, Writer: &buf}},
		Checks:   []harnessx.Check{{ID: "smuggling", Findings: []harnessx.Finding{{ID: "request-smuggling", CVSSScore: 8.9, CWEID: "CWE-444"}}}},
	})
	r.OnCheckComplete(harnessx.Result{CheckID: "smuggling", Observations: []harnessx.Observation{{Title: "h2 negotiated", Informational: true}}})
	r.OnScanComplete(harnessx.ScanSummary{})

	require.NoError(t, r.Err())
	require.Len(t, mFormatter.report.Findings, 1)
	f := mFormatter.report.Findings[0]
	assert.Equal(t, reportx.SeverityInfo, f.Severity)
	assert.Empty(t, f.CWEID)
}
