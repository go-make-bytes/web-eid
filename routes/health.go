package routes

import (
	"azugo.io/azugo"
	"github.com/valyala/fasthttp"
)

// healthz is the liveness probe.
func (r *router) healthz(ctx *azugo.Context) {
	ctx.SkipRequestLog()
	ctx.Text("ok")
}

// readyz reports readiness: the Web eID engine (trusted CA material, validator
// and signer) was built successfully at startup. An engine that trusts no
// certificate yet says so but stays ready: a failing probe would hold back a
// rollout or restart the process, and neither brings the certificates sooner.
func (r *router) readyz(ctx *azugo.Context) {
	ctx.SkipRequestLog()
	if r.WebEID() == nil {
		ctx.StatusCode(fasthttp.StatusServiceUnavailable)
		ctx.Text("engine not ready")
		return
	}
	if r.WebEID().TrustedCount() == 0 {
		ctx.Text("ready: trust bundle is empty, no card can be checked")
		return
	}
	ctx.Text("ready")
}
