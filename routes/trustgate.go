package routes

import (
	"strings"

	"azugo.io/azugo"
	"github.com/valyala/fasthttp"

	"github.com/gmb-lib/go-platform-kit/errors"
)

// requireTrust answers a check of a certificate with an outage while the engine
// trusts none, the state /readyz names: no card can be judged then, and a
// refusal would blame the card.
func (r *router) requireTrust(next azugo.RequestHandler) azugo.RequestHandler {
	return func(ctx *azugo.Context) {
		path := ctx.Path()
		checksCertificate := strings.HasSuffix(path, "/auth/validate") || strings.HasSuffix(path, "/auth/login") ||
			strings.HasSuffix(path, "/sign/certificate")
		if checksCertificate && r.WebEID().TrustedCount() == 0 {
			ctx.Error(errors.NewProblem("err:webeid:trustNotLoaded",
				errors.WithStatus(fasthttp.StatusServiceUnavailable),
				errors.WithDetail("no trusted certificates are loaded yet")))

			return
		}
		next(ctx)
	}
}
