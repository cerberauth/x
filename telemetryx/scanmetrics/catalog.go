package scanmetrics

import (
	"fmt"
	"io"
	"strings"
)

type catalogEntry struct {
	name, kind, title, description string
	dims                           []string
	dimOrder                       map[string][]string
	direction                      string
	ratio                          [2]string
}

const (
	kindCounter = "counter"
	kindRatio   = "ratio"
	dimCheck    = "check"
	dimSeverity = "severity"
	dimStatus   = "status"
)

func catalogEntries() []catalogEntry {
	sev := map[string][]string{dimSeverity: Severities}
	return []catalogEntry{
		{name: MetricChecks, kind: kindCounter, title: "Check results", description: "Every check run in a scan, by outcome. Error means the check could not be evaluated.", dims: []string{dimStatus}, dimOrder: map[string][]string{dimStatus: {StatusVulnerable, StatusPassed, StatusSkipped, StatusError}}},
		{name: MetricVulnerable, kind: kindCounter, title: "Vulnerable checks", description: "Deprecated, superseded by scan.finding-found. Checks that reported at least one finding, by check and by the most severe finding.", dims: []string{dimCheck, dimSeverity}, dimOrder: sev},
		{name: MetricFindings, kind: "value", title: "Findings per scan", description: "Findings reported by one scan, by severity, zeros included.", dims: []string{dimSeverity}, dimOrder: sev},
		{name: MetricCheckDuration, kind: "duration", title: "Check duration", description: "Time each check takes to run.", dims: []string{dimCheck}, direction: "down_is_good"},
		{name: MetricFindingTested, kind: kindCounter, title: "Findings tested", description: "One per finding type a check actually tested, found or clean.", dims: []string{"finding"}},
		{name: MetricFindingFound, kind: kindCounter, title: "Findings found", description: "One per finding type a check observed, by the finding's severity.", dims: []string{"finding", dimSeverity}, dimOrder: sev},
		{name: MetricFindingResults, kind: kindCounter, title: "Finding results", description: "Every finding result: found, tested clean, covered by another check, skipped, over budget or in error.", dims: []string{dimStatus}, dimOrder: map[string][]string{dimStatus: FindingStatuses}},
		{name: "scan.finding-hit-rate", kind: kindRatio, title: "Finding hit rate", description: "Finding types observed over finding types tested.", ratio: [2]string{"{ metric: scan.finding-found }", "{ metric: scan.finding-tested }"}},
		{name: MetricCheckRequests, kind: "value", title: "Requests per check", description: "Requests one check run made, to calibrate the declared cost.", dims: []string{dimCheck}},
		{name: MetricCheckCostWeight, kind: kindCounter, title: "Checks by declared weight", description: "Checks run, by declared cost weight, to compare with their duration.", dims: []string{"weight"}, dimOrder: map[string][]string{"weight": Weights}},
		{name: MetricShortCircuit, kind: kindCounter, title: "Short-circuit decisions", description: "Checks skipped as covered, and in shadow mode those that would have been. would-skip counts every shadow decision, would-skip-missed those where the check then reported a finding no earlier check had.", dims: []string{dimCheck, "outcome"}, dimOrder: map[string][]string{"outcome": ShortCircuitOutcomes}},
		{name: "scan.short-circuit-miss-rate", kind: kindRatio, title: "Short-circuit miss rate", description: "Shadow decisions that would have lost a finding, over all shadow decisions. A pair of checks is only short-circuited while it stays 0.", direction: "down_is_good", ratio: [2]string{"{ metric: scan.short-circuit, where: { outcome: would-skip-missed } }", "{ metric: scan.short-circuit, where: { outcome: would-skip } }"}},
		{name: MetricShortCircuitSavedRequests, kind: kindCounter, title: "Requests saved by short-circuit", description: "Requests a skipped check would have made: measured in shadow mode, declared when skipped.", dims: []string{dimCheck}},
		{name: MetricShortCircuitSavedTime, kind: "duration", title: "Time saved by short-circuit", description: "Time a shadow-skipped check took.", dims: []string{dimCheck}},
		{name: MetricBudgetExcluded, kind: kindCounter, title: "Checks over budget", description: "Checks left out by --budget.", dims: []string{dimCheck}},
	}
}

// WriteCatalog writes the metric catalog entries of the scan metrics, to
// paste under the metrics key of a tool's catalog.
func WriteCatalog(w io.Writer) error {
	var b strings.Builder
	for _, e := range catalogEntries() {
		fmt.Fprintf(&b, "  - name: %s\n    kind: %s\n    title: %q\n    description: %q\n", e.name, e.kind, e.title, e.description)
		if e.kind == kindRatio {
			b.WriteString("    unit: \"%\"\n    scale: 100\n")
		}
		if e.direction != "" {
			fmt.Fprintf(&b, "    direction: %s\n", e.direction)
		}
		if len(e.dims) > 0 {
			fmt.Fprintf(&b, "    dims: [%s]\n", strings.Join(e.dims, ", "))
		}
		if len(e.dimOrder) > 0 {
			b.WriteString("    dim_order:\n")
			for _, d := range e.dims {
				if order, ok := e.dimOrder[d]; ok {
					fmt.Fprintf(&b, "      %s: [%s]\n", d, strings.Join(order, ", "))
				}
			}
		}
		if e.kind == kindRatio {
			fmt.Fprintf(&b, "    numerator: %s\n    denominator: %s\n", e.ratio[0], e.ratio[1])
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
