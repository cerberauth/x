package telemetryx

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/getargvio/argvio-go"
	"github.com/getargvio/argvio-go/cobrasdk"
	"github.com/spf13/cobra"
	coltracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"

	"github.com/cerberauth/x/telemetryx/scanmetrics"
)

var errFindings = errors.New("")

type sent struct {
	spans    map[string]*tracepb.Span
	logs     []byte
	exitCode int
}

func (s sent) attr(span, key string) string {
	for _, kv := range s.spans[span].GetAttributes() {
		if kv.GetKey() == key {
			return kv.GetValue().GetStringValue()
		}
	}
	return ""
}

func runCLI(t *testing.T, opts []InstrumentOption, run func(*cobra.Command) error) sent {
	t.Helper()
	isolateArgvioEnv(t)
	var mu sync.Mutex
	got := sent{spans: map[string]*tracepb.Span{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/logs":
			got.logs = append(got.logs, body...)
		case "/v1/traces":
			var req coltracepb.ExportTraceServiceRequest
			if err := proto.Unmarshal(body, &req); err != nil {
				t.Errorf("decoding traces: %v", err)
			}
			for _, rs := range req.GetResourceSpans() {
				for _, ss := range rs.GetScopeSpans() {
					for _, span := range ss.GetSpans() {
						got.spans[span.GetName()] = span
					}
				}
			}
		}
	}))
	defer srv.Close()

	useArgvioAt(t, srv.URL)
	setArgs(t, "scan")
	origClient, origDefault, origExit := argvioClient, argvio.Default(), osExit
	t.Cleanup(func() { argvioClient, osExit = origClient, origExit; argvio.SetDefault(origDefault) })

	root := &cobra.Command{Use: "mycli", SilenceErrors: true, SilenceUsage: true}
	root.AddCommand(&cobra.Command{Use: "scan", RunE: func(cmd *cobra.Command, _ []string) error { return run(cmd) }})
	shutdown := Instrument(root, "1.0.0", "argv_live_pub_test", opts...)
	osExit = func(code int) { got.exitCode = code }
	root.SetArgs([]string{"scan"})
	_ = root.ExecuteContext(context.Background())
	if err := shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	return got
}

func TestWithOutcome(t *testing.T) {
	findings := WithOutcome(func(e cobrasdk.Exit) argvio.CommandOutcome {
		if e.Command.Name() != "scan" {
			return argvio.CommandOutcomeByExitCode
		}
		if (e.Code == 1 && e.Err == nil) || errors.Is(e.Err, errFindings) {
			return argvio.CommandSuccess
		}
		return argvio.CommandOutcomeByExitCode
	})
	exit := func(code int) func(*cobra.Command) error {
		return func(cmd *cobra.Command) error { Exit(cmd, code); return nil }
	}
	returns := func(err error) func(*cobra.Command) error {
		return func(*cobra.Command) error { return err }
	}
	fatal := func(cmd *cobra.Command) error { Fatal(cmd, errors.New("unreachable")); return nil }

	for _, c := range []struct {
		name    string
		opts    []InstrumentOption
		run     func(*cobra.Command) error
		outcome string
		failed  bool
	}{
		{"findings through Exit", []InstrumentOption{findings}, exit(1), "success", false},
		{"findings as a sentinel error", []InstrumentOption{findings}, returns(errFindings), "success", false},
		{"clean scan", []InstrumentOption{findings}, returns(nil), "", false},
		{"technical error returned", []InstrumentOption{findings}, returns(errors.New("unreachable")), "", true},
		{"technical error through Fatal", []InstrumentOption{findings}, fatal, "", true},
		{"other exit code", []InstrumentOption{findings}, exit(2), "", true},
		{"Exit without the option", nil, exit(1), "", true},
		{"sentinel without the option", nil, returns(errFindings), "", true},
		{"nil function", []InstrumentOption{WithOutcome(nil)}, exit(1), "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := runCLI(t, c.opts, c.run)

			command := "cli.command.scan"
			if got.spans[command] == nil {
				t.Fatalf("no command span in %v", got.spans)
			}
			if outcome := got.attr(command, "cli.command.outcome"); outcome != c.outcome {
				t.Errorf("outcome = %q, want %q", outcome, c.outcome)
			}
			if failed := bytes.Contains(got.logs, []byte("cli.error.raised")); failed != c.failed {
				t.Errorf("error recorded = %v, want %v", failed, c.failed)
			}
		})
	}
}

func TestInstrument_RecordsStepsUnderTheCommandSpan(t *testing.T) {
	checks := []harnessx.Check{{ID: "jwt.alg_none", Run: func(context.Context, harnessx.Target, harnessx.ResultStore) (harnessx.Result, error) {
		return harnessx.Result{}, nil
	}}}
	scan := func(cmd *cobra.Command) {
		reporter := scanmetrics.New(cmd.Context(), scanmetrics.Config{Checks: checks})
		if _, err := harnessx.New().RunScenario(cmd.Context(), harnessx.Target{}, harnessx.Scenario{Checks: checks, Reporters: []harnessx.Reporter{reporter}}); err != nil {
			t.Fatal(err)
		}
	}

	for name, end := range map[string]func(*cobra.Command) error{
		"returning": func(*cobra.Command) error { return nil },
		"exiting":   func(cmd *cobra.Command) error { Exit(cmd, 1); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			got := runCLI(t, nil, func(cmd *cobra.Command) error {
				scan(cmd)
				scan(cmd)
				return end(cmd)
			})

			step := got.spans["cli.step.jwt.alg_none"]
			command := got.spans["cli.command.scan"]
			if step == nil || command == nil {
				t.Fatalf("spans = %v", got.spans)
			}
			if !bytes.Equal(step.GetParentSpanId(), command.GetSpanId()) || !bytes.Equal(step.GetTraceId(), command.GetTraceId()) {
				t.Errorf("step is not a child of the command span: %v, %v", step, command)
			}
		})
	}
}
