package reportx

import (
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMinConfidenceFromFlags(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want reportx.Confidence
		err  bool
	}{
		{name: "default", want: reportx.ConfidenceFirm},
		{name: "set", args: []string{"--min-confidence", "confirmed"}, want: reportx.ConfidenceConfirmed},
		{name: "selected scans", args: []string{"--scans", "jwt.*"}, want: ""},
		{name: "selected scans and set", args: []string{"--scans", "jwt.*", "--min-confidence", "firm"}, want: reportx.ConfidenceFirm},
		{name: "empty scans", args: []string{"--scans", ""}, want: reportx.ConfidenceFirm},
		{name: "unknown", args: []string{"--min-confidence", "certain"}, err: true},
		{name: "empty", args: []string{"--min-confidence", ""}, err: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := &cobra.Command{Use: "scan"}
			cmd.Flags().StringArray("scans", nil, "")
			RegisterConfidenceFlag(cmd)
			RegisterConfidenceFlag(cmd)
			require.NoError(t, cmd.ParseFlags(tc.args))
			got, err := MinConfidenceFromFlags(cmd)
			if tc.err {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestFailingObservations(t *testing.T) {
	observations := []harnessx.Observation{
		{Title: "tentative", Confidence: harnessx.ConfidenceTentative},
		{Title: "firm", Confidence: harnessx.ConfidenceFirm},
		{Title: "unspecified"},
		{Title: "note", Informational: true},
	}
	var titles []string
	for _, o := range FailingObservations(observations, reportx.ConfidenceFirm) {
		titles = append(titles, o.Title)
	}
	assert.Equal(t, []string{"firm", "unspecified"}, titles)
	assert.Len(t, FailingObservations(observations, ""), 3)
}
