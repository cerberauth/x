package harnessreport

import (
	"github.com/cerberauth/harnessx"
	"github.com/cerberauth/reportx/enrich"
	"github.com/cerberauth/reportx/evidence"
)

// Evidence builds the report evidence of the decisive exchange and of the
// baseline it was compared to, with credentials redacted. It returns nil
// without a decisive exchange.
func Evidence(summary string, exchange, baseline *harnessx.Exchange, opts ...enrich.RedactOption) *evidence.HTTPEvidence {
	if exchange == nil {
		return nil
	}
	ev := httpEvidence(exchange)
	ev.Summary = summary
	if baseline != nil {
		ev.Baseline = httpEvidence(baseline)
	}
	enrich.RedactCredentials(ev, opts...)
	return ev
}

func httpEvidence(exchange *harnessx.Exchange) *evidence.HTTPEvidence {
	return &evidence.HTTPEvidence{
		RequestMethod:   exchange.Method,
		RequestURL:      exchange.URL,
		RequestHeaders:  exchange.RequestHeader,
		RequestBody:     exchange.RequestBody,
		ResponseStatus:  exchange.StatusCode,
		ResponseHeaders: exchange.ResponseHeader,
		ResponseBody:    exchange.ResponseBody,
	}
}
