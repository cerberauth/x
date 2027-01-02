package reportx

import (
	"fmt"
	"slices"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// MinConfidenceFlag is the name of the flag RegisterConfidenceFlag binds.
const MinConfidenceFlag = "min-confidence"

// RegisterConfidenceFlag binds --min-confidence to cmd, firm by default. It is
// idempotent, see RegisterFormatFlags. Call it after registering --scans, so
// the usage mentions it.
func RegisterConfidenceFlag(cmd *cobra.Command) {
	if cmd.Flags().Lookup(MinConfidenceFlag) != nil {
		return
	}
	usage := "least confidence of the findings shown in the terminal and failing the command: tentative | firm | confirmed"
	if cmd.Flags().Lookup("scans") != nil {
		usage += " (any when --scans selects the checks)"
	}
	cmd.Flags().String(MinConfidenceFlag, string(reportx.ConfidenceFirm), usage)
}

// ParseMinConfidence parses the value of --min-confidence.
func ParseMinConfidence(value string) (reportx.Confidence, error) {
	switch c := reportx.Confidence(value); c {
	case reportx.ConfidenceTentative, reportx.ConfidenceFirm, reportx.ConfidenceConfirmed:
		return c, nil
	default:
		return "", fmt.Errorf("--%s must be one of: tentative, firm, confirmed", MinConfidenceFlag)
	}
}

// MinConfidenceFromFlags returns the confidence from which findings are shown
// in the terminal and fail cmd: --min-confidence when set, otherwise any when
// --scans selects the checks, and firm if not.
func MinConfidenceFromFlags(cmd *cobra.Command) (reportx.Confidence, error) {
	value, err := cmd.Flags().GetString(MinConfidenceFlag)
	if err != nil {
		return "", err
	}
	minimum, err := ParseMinConfidence(value)
	if err != nil {
		return "", err
	}
	if !cmd.Flags().Changed(MinConfidenceFlag) && scansSelected(cmd) {
		return "", nil
	}
	return minimum, nil
}

// scansSelected reports whether --scans names a check: CI wrappers pass it
// empty when their input is.
func scansSelected(cmd *cobra.Command) bool {
	scans := cmd.Flags().Lookup("scans")
	if scans == nil || !scans.Changed {
		return false
	}
	if list, ok := scans.Value.(pflag.SliceValue); ok {
		return slices.ContainsFunc(list.GetSlice(), func(s string) bool { return s != "" })
	}
	return scans.Value.String() != ""
}

// FailingObservations returns the observations that can fail a command: those
// that are not informational and at least as certain as minimum.
func FailingObservations(observations []harnessx.Observation, minimum reportx.Confidence) []harnessx.Observation {
	var out []harnessx.Observation
	for _, o := range observations {
		if !o.Informational && reportx.Confidence(o.Confidence).AtLeast(minimum) {
			out = append(out, o)
		}
	}
	return out
}
