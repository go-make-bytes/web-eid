package routes

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	webeidazugo "github.com/gmb-lib/go-web-eid/azugo"
	webeid "github.com/go-make-bytes/web-eid"
)

// startEngine starts an engine that trusts what dir holds, synced at run time.
func startEngine(t *testing.T, dir string) (*webeid.App, *azugo.TestApp) {
	t.Helper()
	t.Setenv("METRICS_ENABLED", "false")
	t.Setenv("SERVICE_NAME", "web-eid")
	t.Setenv("ENVIRONMENT", "development")
	t.Setenv("AUTH_ISSUER_URL", "http://localhost:8080")
	t.Setenv("SERVICE_AUDIENCE", "svc:web-eid")
	t.Setenv("WEBEID_ORIGIN", cardOrigin)
	t.Setenv("WEBEID_TRUSTED_CA_CERTS_PATH", dir)
	t.Setenv("WEBEID_OCSP_ENABLED", "false")
	t.Setenv("WEBEID_TRUST_ANCHOR_URL", "http://127.0.0.1:1/v1/anchors")

	a, err := webeid.New(nil, "0.0.0-test")
	qt.Assert(t, qt.IsNil(err))
	a.SetAuthMiddleware(webeid.TestAuthMiddleware())
	qt.Assert(t, qt.IsNil(Init(a)))
	app := azugo.NewTestApp(a.App)
	app.Start(t)
	t.Cleanup(app.Stop)

	return a, app
}

// answerOf posts body and returns the status and the code of the problem, if any.
func answerOf(t *testing.T, app *azugo.TestApp, path string, body any) (int, string) {
	t.Helper()
	tc := app.TestClient()
	resp, err := tc.PostJSON(path, body, tc.WithHeader("X-Test-Scopes", "signatures:read"))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	raw, err := resp.BodyUncompressed()
	qt.Assert(t, qt.IsNil(err))
	var problem struct {
		Code string `json:"code"`
	}
	qt.Assert(t, qt.IsNil(json.Unmarshal(raw, &problem)))

	return resp.StatusCode(), problem.Code
}

// A verdict on a card names itself by code, so that a caller can tell it from a
// refusal of the call.
func TestARefusedCardIsNamedByCode(t *testing.T) {
	dir := t.TempDir()
	qt.Assert(t, qt.IsNil(os.WriteFile(filepath.Join(dir, "ca.pem"), newCard(t).caPEM, 0o600)))
	_, app := startEngine(t, dir)

	nonce := "a-nonce-the-caller-issued-for-this-sign-in-0123"
	status, code := answerOf(t, app, "/auth/validate",
		webeidazugo.ValidateRequest{AuthToken: newCard(t).token(t, nonce), Nonce: nonce})
	qt.Check(t, qt.Equals(status, fasthttp.StatusUnauthorized))
	qt.Check(t, qt.Equals(code, "err:webeid:certificateNotTrusted"))
}

// While nothing is trusted no card is judged: the checks answer that the engine
// cannot make them now, and make them once the certificates are there.
func TestNothingTrustedYetIsNotAVerdictOnACard(t *testing.T) {
	dir := t.TempDir()
	a, app := startEngine(t, dir)
	c := newCard(t)
	nonce := "a-nonce-the-caller-issued-for-this-sign-in-0123"
	validate := webeidazugo.ValidateRequest{AuthToken: c.token(t, nonce), Nonce: nonce}

	for path, body := range map[string]any{
		"/auth/validate":    validate,
		"/auth/login":       webeidazugo.LoginRequest{AuthToken: c.token(t, nonce)},
		"/sign/certificate": webeidazugo.SigningCertificateRequest{Certificate: base64.StdEncoding.EncodeToString(c.leaf)},
	} {
		status, code := answerOf(t, app, path, body)
		qt.Check(t, qt.Equals(status, fasthttp.StatusServiceUnavailable), qt.Commentf("%s", path))
		qt.Check(t, qt.Equals(code, "err:webeid:trustNotLoaded"), qt.Commentf("%s", path))
	}

	qt.Assert(t, qt.IsNil(os.WriteFile(filepath.Join(dir, "ca.pem"), c.caPEM, 0o600)))
	_, err := a.WebEID().ReloadTrust()
	qt.Assert(t, qt.IsNil(err))

	tc := app.TestClient()
	resp, err := tc.PostJSON("/auth/validate", validate, tc.WithHeader("X-Test-Scopes", "signatures:read"))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))
}
