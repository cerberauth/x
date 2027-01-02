package harnessreport_test

import (
	"net/http"
	"testing"

	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx/enrich"
	"github.com/cerberauth/x/reportx/harnessreport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEvidence(t *testing.T) {
	assert.Nil(t, harnessreport.Evidence("nothing", nil, nil))

	exchange := &harnessx.Exchange{Method: "GET", URL: "https://example.com/a", RequestHeader: http.Header{"Authorization": {"Bearer t"}, "X-Token": {"s3cr3t-value"}}, StatusCode: 200}
	baseline := &harnessx.Exchange{Method: "GET", URL: "https://example.com/b", RequestHeader: http.Header{"Cookie": {"session=1"}}, StatusCode: 401}

	ev := harnessreport.Evidence("accepted", exchange, baseline, enrich.WithSecrets("s3cr3t-value"))

	require.NotNil(t, ev)
	assert.Equal(t, "accepted", ev.Summary)
	assert.Equal(t, 200, ev.ResponseStatus)
	assert.Equal(t, enrich.RedactedValue, ev.RequestHeaders["Authorization"][0])
	assert.Equal(t, enrich.RedactedValue, ev.RequestHeaders["X-Token"][0])
	require.NotNil(t, ev.Baseline)
	assert.Equal(t, 401, ev.Baseline.ResponseStatus)
	assert.Equal(t, enrich.RedactedValue, ev.Baseline.RequestHeaders["Cookie"][0])
	assert.Equal(t, "Bearer t", exchange.RequestHeader.Get("Authorization"))
}
