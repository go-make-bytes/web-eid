package routes

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	webeidazugo "github.com/gmb-lib/go-web-eid/azugo"
	webeid "github.com/go-make-bytes/web-eid"
)

// revocationLine makes one sign-in check against a responder and returns what
// the log says about its failure.
func revocationLine(t *testing.T, env map[string]string, respond func(http.ResponseWriter)) map[string]any {
	t.Helper()
	responder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		respond(w)
	}))
	t.Cleanup(responder.Close)
	scene := newRevocationScene(t, responder.URL)

	dir := t.TempDir()
	qt.Assert(t, qt.IsNil(os.WriteFile(filepath.Join(dir, "ca.pem"), scene.card.caPEM, 0o600)))
	t.Setenv("METRICS_ENABLED", "false")
	t.Setenv("SERVICE_NAME", "web-eid")
	t.Setenv("ENVIRONMENT", "development")
	t.Setenv("AUTH_ISSUER_URL", "http://localhost:8080")
	t.Setenv("SERVICE_AUDIENCE", "svc:web-eid")
	t.Setenv("WEBEID_ORIGIN", cardOrigin)
	t.Setenv("WEBEID_TRUSTED_CA_CERTS_PATH", dir)
	for k, v := range env {
		t.Setenv(k, v)
	}

	a, err := webeid.New(nil, "0.0.0-test")
	qt.Assert(t, qt.IsNil(err))
	a.SetAuthMiddleware(webeid.TestAuthMiddleware())
	qt.Assert(t, qt.IsNil(Init(a)))
	app := azugo.NewTestApp(a.App)
	app.Start(t)
	t.Cleanup(app.Stop)
	core, logs := observer.New(zap.DebugLevel)
	qt.Assert(t, qt.IsNil(app.ReplaceLogger(zap.New(core))))

	nonce := "a-nonce-the-caller-issued-for-this-sign-in-0123"
	status, _ := answerOf(t, app, "/auth/validate",
		webeidazugo.ValidateRequest{AuthToken: scene.card.token(t, nonce), Nonce: nonce})
	qt.Assert(t, qt.Equals(status, fasthttp.StatusBadGateway))
	lines := logs.FilterMessage("certificate revocation check failed").All()
	qt.Assert(t, qt.HasLen(lines, 1))

	return lines[0].ContextMap()
}

// The cause is short and printable whatever the responder sends, and the
// responder's text does not choose the reason.
func TestRevocationCauseIsShortAndPrintable(t *testing.T) {
	line := revocationLine(t, nil, func(w http.ResponseWriter) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nnonce does not match\x1b"+strings.Repeat("x", 1<<20)+"\r\n\r\n")
	})

	cause, _ := line["error.cause"].(string)
	qt.Check(t, qt.IsTrue(len(cause) > 0 && len(cause) <= 512), qt.Commentf("%d bytes", len(cause)))
	qt.Check(t, qt.Equals(strings.IndexFunc(cause, func(r rune) bool { return !unicode.IsPrint(r) }), -1))
	reason, _ := line["reason"].(string)
	qt.Check(t, qt.StringContains(reason, "could not be reached"))
}

// A responder's address is logged without what may hold a key.
func TestRevocationCauseKeepsNoQuery(t *testing.T) {
	line := revocationLine(t, map[string]string{
		"WEBEID_DESIGNATED_OCSP_URL": `http://someone:made-up-pass@127.0.0.1:1/check?apikey=made-up"key value`,
	}, func(http.ResponseWriter) {})

	cause, _ := line["error.cause"].(string)
	qt.Check(t, qt.StringContains(cause, "http://127.0.0.1:1/check"))
	for _, secret := range []string{"made-up", "apikey", "someone", "key value"} {
		qt.Check(t, qt.Not(qt.StringContains(cause, secret)))
	}
}
