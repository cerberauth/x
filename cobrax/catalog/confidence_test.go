package catalog

import (
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
)

func TestCheckConfidence(t *testing.T) {
	cat := fromChecks("tool", []harnessx.Check{{ID: "a", Name: "A", Confidence: harnessx.ConfidenceFirm}})
	assert.Equal(t, "firm", cat.Checks[0].Confidence)
	text, _ := cat.renderCheck(cat.Checks[0], plainStyler())
	assert.Regexp(t, `Confidence:\s+firm`, text)
}
