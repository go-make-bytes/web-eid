package webeid

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"azugo.io/azugo"
	"go.uber.org/zap"

	"github.com/gmb-lib/go-web-eid/exceptions"
)

// logRevocationFailures logs why a certificate revocation check failed, before
// next answers the request. The answer to the caller and its log line say only
// that the check failed; an operator needs to know whether the responder, its
// certificate or a setting is at fault.
//
// The cause speaks of the responder and its answer. It holds nothing of the
// certificate being checked but the responder's address, which its issuer wrote
// into it. It can quote what the responder sent, so it is cut short.
func logRevocationFailures(next func(*azugo.Context, error) bool) func(*azugo.Context, error) bool {
	return func(ctx *azugo.Context, err error) bool {
		var e *exceptions.Error
		if errors.As(err, &e) && e.Code == exceptions.ErrOCSPRequestFailed.Code && e.Err != nil {
			ctx.Log().Error("certificate revocation check failed",
				zap.String("reason", revocationReason(e.Err)),
				zap.String("error.cause", causeForLog(e.Err)))
		}

		return next(ctx, err)
	}
}

const revocationGeneral = "the responder could not be reached, or its answer could not be read"

// causeLimit is the most of a cause the log takes, in bytes.
const causeLimit = 512

var urlInText = regexp.MustCompile(`(?i)https?://[^\s"]+`)

// causeForLog is the cause as printable text of at most causeLimit bytes, with
// every address cut to its scheme, host and path: a query or a user name in an
// address may be a key.
func causeForLog(cause error) string {
	text := cause.Error()
	// A failed call quotes its whole address, spaces and quotes included.
	var call *url.Error
	if errors.As(cause, &call) {
		text = strings.ReplaceAll(text, strconv.Quote(call.URL), strconv.Quote(bareAddress(call.URL)))
	}
	text = urlInText.ReplaceAllStringFunc(text, bareAddress)

	var out strings.Builder
	for _, r := range text {
		if !unicode.IsPrint(r) {
			r = ' '
		}
		if out.Len()+utf8.RuneLen(r) > causeLimit {
			break
		}
		out.WriteRune(r)
	}

	return out.String()
}

// bareAddress is address without its user, query and fragment.
func bareAddress(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		cut, _, _ := strings.Cut(address, "?")
		if scheme, rest, found := strings.Cut(cut, "://"); found {
			if _, host, user := strings.Cut(rest, "@"); user {
				return scheme + "://" + host
			}
		}

		return cut
	}

	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}).String()
}

// revocationReasons puts the library's causes, known by their text, in words an
// operator can act on. The first that matches is taken.
var revocationReasons = []struct{ cause, reason string }{
	{"responder returned HTTP 3", "the responder answered with a redirect, which is not followed: the address in use " +
		"(the certificate's own, or WEBEID_DESIGNATED_OCSP_URL) must answer itself"},
	{"responder returned HTTP ", "the responder answered with an error status"},
	{"response is too large", "the responder's answer is longer than 32 KiB"},
	{"not for OCSP signing", "the responder signed with a certificate not made for answering revocation checks " +
		"(it lacks the OCSPSigning usage)"},
	{"not signed by the issuer", "the responder signed with a certificate that the card's issuer did not issue"},
	{"certificate is not valid now", "the responder's signing certificate has expired or is not valid yet"},
	{"not signed by the designated responder", "the answer is not signed by the designated responder's certificate"},
	{"signature does not verify", "the answer's signature does not verify with the responder's certificate"},
	{"nonce does not match", "the answer carries another one-time value than the one sent: list a responder that " +
		"cannot return it as sent in WEBEID_OCSP_NONCE_DISABLED_URLS (not read for WEBEID_DESIGNATED_OCSP_URL)"},
	{"certificate of another issuer", "the answer is about a certificate of another issuer"},
	{"not on the configured allowlist", "the certificate's responder is not listed in " +
		"WEBEID_OCSP_ALLOWED_RESPONDERS: trying again will not help, add the responder to it"},
	{"no OCSP responder URL", "the certificate names no responder: trying again will not help, name one that " +
		"answers for its issuer in WEBEID_DESIGNATED_OCSP_URL"},
	{"thisUpdate is", "the answer's time does not fit this service's clock: check both clocks"},
	{"nextUpdate has passed", "the answer has expired: check both clocks"},
	{"unknown certificate status", "the responder does not know the certificate: trying again will not help, " +
		"check that it is the responder for the certificate's issuer and ask the issuer about the card"},
	{"error from server: unauthorized", "the responder answered \"unauthorized\": it does not answer for this " +
		"certificate or for this service: check the responder's address and that it serves the certificate's issuer"},
	{"error from server: try later", "the responder asked to try again later"},
	{"error from server: ", "the responder answered with an error instead of a status"},
	{"no response matching", "the responder's answer is about another certificate"},
	{"parse issuer public key info", "the public key of the certificate's issuer cannot be read: check the " +
		"trusted certificates"},
	{"response cannot be accepted", "the responder's answer could not be read"},
}

func revocationReason(cause error) string {
	if errors.Is(cause, context.DeadlineExceeded) {
		return "the responder did not answer in time (WEBEID_OCSP_REQUEST_TIMEOUT)"
	}
	// A call that failed quotes what came over the wire, which must not choose
	// the words.
	var call *url.Error
	if errors.As(cause, &call) {
		return revocationGeneral
	}
	text := cause.Error()
	for _, r := range revocationReasons {
		if strings.Contains(text, r.cause) {
			return r.reason
		}
	}

	return revocationGeneral
}
