package telemetryx

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cerberauth/harnessx"
	"github.com/getargvio/argvio-go"
	"github.com/spf13/cobra"

	"github.com/cerberauth/x/telemetryx/scanmetrics"
)

// A package-level handle made before Instrument records on the client
// Instrument creates, and follows the default when Instrument runs again.
func TestHandles_BindToTheCurrentClient(t *testing.T) {
	isolateArgvioEnv(t)
	k := argvio.NewCounter("early.counter")
	for _, name := range []string{"first", "second"} {
		t.Run(name, func(t *testing.T) {
			metrics, _ := collect(t, func(ctx context.Context) { k.Add(ctx, 1) })
			if !strings.Contains(metrics, "early.counter") {
				t.Error("expected the counter to be sent by this Instrument's client")
			}
		})
	}
}

// argvio's cobrasdk records a panicking command and flushes before the panic
// goes on; check it still does through Instrument.
func TestInstrument_RecordsPanicsWithoutTheValue(t *testing.T) {
	isolateArgvioEnv(t)
	var mu sync.Mutex
	var logs []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		if r.URL.Path == "/v1/logs" {
			logs = append(logs, b...)
		}
		mu.Unlock()
	}))
	defer srv.Close()
	useArgvioAt(t, srv.URL)
	setArgs(t, "sub")
	origClient := argvioClient
	t.Cleanup(func() { argvioClient = origClient })

	var ran bool
	root := newTestRoot(&ran)
	root.Commands()[0].Run = func(*cobra.Command, []string) { panic("secret-user-input") }
	shutdown := Instrument(root, "1.0.0", "argv_live_pub_test")
	defer shutdown(context.Background()) //nolint:errcheck

	root.SetArgs([]string{"sub"})
	func() {
		defer func() {
			if r := recover(); r != "secret-user-input" {
				t.Errorf("expected the original panic to go on, got %v", r)
			}
		}()
		_ = root.Execute()
	}()

	// No shutdown call before reading: the panic path must have flushed.
	mu.Lock()
	defer mu.Unlock()
	got := string(logs)
	for _, want := range []string{"cli.error.raised", "internal", "panic"} {
		if !strings.Contains(got, want) {
			t.Errorf("expected %q in the flushed logs", want)
		}
	}
	if strings.Contains(got, "secret-user-input") {
		t.Error("expected the panic value not to be sent")
	}
}

// scanmetrics times each check that ran, by check ID, and leaves out the
// checks that were skipped.
func TestScanMetrics_ReportsCheckDuration(t *testing.T) {
	isolateArgvioEnv(t)
	metrics, _ := collect(t, func(ctx context.Context) {
		r := scanmetrics.New(ctx, scanmetrics.Config{})
		r.OnCheckComplete(harnessx.Result{CheckID: "algnone", Duration: 150 * time.Millisecond})
		r.OnCheckComplete(harnessx.Result{CheckID: "skipped-check", Skipped: true, Duration: time.Second})
	})
	for _, want := range []string{scanmetrics.MetricCheckDuration, "algnone"} {
		if !strings.Contains(metrics, want) {
			t.Errorf("expected %q in the metrics sent", want)
		}
	}
	if strings.Contains(metrics, "skipped-check") {
		t.Error("expected a skipped check not to be timed")
	}
}

func TestScanMetrics_ReportsFindingMetrics(t *testing.T) {
	isolateArgvioEnv(t)
	finding := harnessx.Finding{ID: "jwt-alg-none", CVSSScore: 9.3}
	metrics, _ := collect(t, func(ctx context.Context) {
		r := scanmetrics.New(ctx, scanmetrics.Config{Checks: []harnessx.Check{{ID: "algnone", Findings: []harnessx.Finding{finding}}}})
		r.OnCheckComplete(harnessx.Result{
			CheckID:      "algnone",
			Requests:     3,
			ShortCircuit: harnessx.ShortCircuitWouldSkipMissed,
			Observations: []harnessx.Observation{{FindingID: finding.ID, Title: "secret-evidence"}},
			Findings:     []harnessx.FindingResult{{FindingID: finding.ID, Status: harnessx.FindingFound}},
		})
		r.OnScanComplete(harnessx.ScanSummary{})
	})
	for _, want := range []string{
		scanmetrics.MetricFindingTested, scanmetrics.MetricFindingFound, scanmetrics.MetricFindingResults,
		scanmetrics.MetricCheckRequests, scanmetrics.MetricShortCircuit, "jwt-alg-none", "would-skip-missed",
	} {
		if !strings.Contains(metrics, want) {
			t.Errorf("expected %q in the metrics sent", want)
		}
	}
	if strings.Contains(metrics, "secret-evidence") {
		t.Error("expected observation text never to be sent")
	}
}
