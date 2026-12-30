package routes

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/crypto/ocsp"

	webeidazugo "github.com/gmb-lib/go-web-eid/azugo"
	webeid "github.com/go-make-bytes/web-eid"
)

// revocationScene is a card whose certificate names a stand-in revocation
// responder, and the engine that trusts the card's authority.
type revocationScene struct {
	card   card
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	serial *big.Int
}

func newAuthority(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	qt.Assert(t, qt.IsNil(err))
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "TEST CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	qt.Assert(t, qt.IsNil(err))
	ca, err := x509.ParseCertificate(der)
	qt.Assert(t, qt.IsNil(err))

	return ca, key
}

func newRevocationScene(t *testing.T, responderURL string) revocationScene {
	t.Helper()
	ca, caKey := newAuthority(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	qt.Assert(t, qt.IsNil(err))
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "HOLDER,TEST", SerialNumber: testHolderCode(), Country: []string{"LV"}},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		OCSPServer: []string{responderURL},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), caKey)
	qt.Assert(t, qt.IsNil(err))

	return revocationScene{
		card:   card{caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), leaf: der, key: key},
		ca:     ca,
		caKey:  caKey,
		serial: leaf.SerialNumber,
	}
}

// answer is a "good" answer about the card, signed by the authority itself.
func (s revocationScene) answer(t *testing.T, change func(*ocsp.Response)) []byte {
	t.Helper()
	tmpl := ocsp.Response{
		Status: ocsp.Good, SerialNumber: s.serial,
		ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour),
	}
	if change != nil {
		change(&tmpl)
	}
	der, err := ocsp.CreateResponse(s.ca, s.ca, tmpl, s.caKey)
	qt.Assert(t, qt.IsNil(err))

	return der
}

// answerByOther is signed by a certificate the authority issued for something
// else than answering revocation checks.
func (s revocationScene) answerByOther(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	qt.Assert(t, qt.IsNil(err))
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "TEST OTHER"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.ca, key.Public(), s.caKey)
	qt.Assert(t, qt.IsNil(err))
	other, err := x509.ParseCertificate(der)
	qt.Assert(t, qt.IsNil(err))
	out, err := ocsp.CreateResponse(s.ca, other, ocsp.Response{
		Status: ocsp.Good, SerialNumber: s.serial, Certificate: other,
		ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour),
	}, key)
	qt.Assert(t, qt.IsNil(err))

	return out
}

// A sign-in whose revocation check fails is refused as before, and the log says
// why in words an operator can act on, without the card holder's name, code or
// certificate.
func TestRefusedRevocationCheckSaysWhy(t *testing.T) {
	otherNonce := func(r *ocsp.Response) {
		value, err := asn1.Marshal([]byte("not-what-was-sent"))
		if err != nil {
			panic(err)
		}
		r.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}, Value: value}}
	}

	for _, c := range []struct {
		name    string
		respond func(t *testing.T, s revocationScene, w http.ResponseWriter, r *http.Request)
		env     map[string]string
		status  int
		why     string
	}{
		{"a good answer", func(t *testing.T, s revocationScene, w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(s.answer(t, nil))
		}, nil, fasthttp.StatusOK, ""},
		{"a redirect", func(_ *testing.T, _ revocationScene, w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		}, nil, fasthttp.StatusBadGateway, "answered with a redirect"},
		{"a certificate not made for it", func(t *testing.T, s revocationScene, w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(s.answerByOther(t))
		}, nil, fasthttp.StatusBadGateway, "not made for answering revocation checks"},
		{"another one-time value", func(t *testing.T, s revocationScene, w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(s.answer(t, otherNonce))
		}, nil, fasthttp.StatusBadGateway, "WEBEID_OCSP_NONCE_DISABLED_URLS"},
		// The setting the reason names is read, as a comma-separated list: the
		// same answer then passes.
		{"another one-time value, the responder listed", func(t *testing.T, s revocationScene, w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(s.answer(t, otherNonce))
		}, map[string]string{"WEBEID_OCSP_NONCE_DISABLED_URLS": "*"}, fasthttp.StatusOK, ""},
		{"an answer too long", func(_ *testing.T, _ revocationScene, w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(make([]byte, 33<<10))
		}, nil, fasthttp.StatusBadGateway, "longer than"},
		{"an error status", func(_ *testing.T, _ revocationScene, w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}, nil, fasthttp.StatusBadGateway, "answered with an error status"},
		{"an answer too late", func(_ *testing.T, _ revocationScene, _ http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		}, map[string]string{"WEBEID_OCSP_REQUEST_TIMEOUT": "200ms"}, fasthttp.StatusBadGateway, "did not answer in time"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var scene revocationScene
			var asked atomic.Int32
			responder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				asked.Add(1)
				// Read the request first: the server then sees the caller leave.
				_, _ = io.Copy(io.Discard, r.Body)
				c.respond(t, scene, w, r)
			}))
			defer responder.Close()
			scene = newRevocationScene(t, responder.URL)

			dir := t.TempDir()
			qt.Assert(t, qt.IsNil(os.WriteFile(filepath.Join(dir, "ca.pem"), scene.card.caPEM, 0o600)))
			t.Setenv("METRICS_ENABLED", "false")
			t.Setenv("SERVICE_NAME", "web-eid")
			t.Setenv("ENVIRONMENT", "development")
			t.Setenv("AUTH_ISSUER_URL", "http://localhost:8080")
			t.Setenv("SERVICE_AUDIENCE", "svc:web-eid")
			t.Setenv("WEBEID_ORIGIN", cardOrigin)
			t.Setenv("WEBEID_TRUSTED_CA_CERTS_PATH", dir)
			for k, v := range c.env {
				if v == "*" {
					v = "http://another.example/," + responder.URL
				}
				t.Setenv(k, v)
			}

			a, err := webeid.New(nil, "0.0.0-test")
			qt.Assert(t, qt.IsNil(err))
			a.SetAuthMiddleware(webeid.TestAuthMiddleware())
			qt.Assert(t, qt.IsNil(Init(a)))
			app := azugo.NewTestApp(a.App)
			app.Start(t)
			defer app.Stop()
			core, logs := observer.New(zap.DebugLevel)
			qt.Assert(t, qt.IsNil(app.ReplaceLogger(zap.New(core))))

			nonce := "a-nonce-the-caller-issued-for-this-sign-in-0123"
			tc := app.TestClient()
			resp, err := tc.PostJSON("/auth/validate",
				webeidazugo.ValidateRequest{AuthToken: scene.card.token(t, nonce), Nonce: nonce},
				tc.WithHeader("X-Test-Scopes", "signatures:read"))
			qt.Assert(t, qt.IsNil(err))
			defer fasthttp.ReleaseResponse(resp)

			qt.Assert(t, qt.Equals(asked.Load(), int32(1)))
			qt.Assert(t, qt.Equals(resp.StatusCode(), c.status))
			lines := logs.FilterMessage("certificate revocation check failed").All()
			if c.why == "" {
				qt.Check(t, qt.HasLen(lines, 0))

				return
			}
			body, err := resp.BodyUncompressed()
			qt.Assert(t, qt.IsNil(err))
			qt.Check(t, qt.StringContains(string(body), "certificate revocation check failed"))
			qt.Check(t, qt.Not(qt.StringContains(string(body), c.why)))

			qt.Assert(t, qt.HasLen(lines, 1))
			qt.Check(t, qt.StringContains(fmt.Sprint(lines[0].ContextMap()["reason"]), c.why))

			digits := strings.TrimPrefix(testHolderCode(), "PNOLV-")
			certificate := base64.StdEncoding.EncodeToString(scene.card.leaf)
			for _, e := range logs.All() {
				line := fmt.Sprint(e.Message, e.ContextMap())
				for _, private := range []string{digits, "HOLDER", certificate} {
					qt.Check(t, qt.Not(qt.StringContains(line, private)))
				}
			}
		})
	}
}
