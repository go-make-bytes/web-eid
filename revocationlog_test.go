package webeid

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/go-quicktest/qt"
	"golang.org/x/crypto/ocsp"

	webocsp "github.com/gmb-lib/go-web-eid/ocsp"
)

// libraryTexts returns the texts of the errors the library's sources make.
func libraryTexts(t *testing.T) []string {
	t.Helper()
	at := reflect.ValueOf(webocsp.NewChecker).Pointer()
	file, _ := runtime.FuncForPC(at).FileLine(at)
	files, err := filepath.Glob(filepath.Join(filepath.Dir(file), "*.go"))
	qt.Assert(t, qt.IsNil(err))

	var texts []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		qt.Assert(t, qt.IsNil(err))
		ast.Inspect(parsed, func(n ast.Node) bool {
			// An error type's own text.
			if fn, ok := n.(*ast.FuncDecl); ok && fn.Name.Name == "Error" && fn.Body != nil {
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						text, err := strconv.Unquote(lit.Value)
						qt.Assert(t, qt.IsNil(err))
						texts = append(texts, text)
					}

					return true
				})
			}
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			fn, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := fn.X.(*ast.Ident)
			if !ok {
				return true
			}
			if name := pkg.Name + "." + fn.Sel.Name; name != "errors.New" && name != "fmt.Errorf" {
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok {
				return true
			}
			text, err := strconv.Unquote(lit.Value)
			qt.Assert(t, qt.IsNil(err))
			// A text that begins with what it wraps is that error's own.
			if !strings.HasPrefix(text, "%w") {
				texts = append(texts, strings.NewReplacer("%d", "500", ": %w", "").Replace(text))
			}

			return true
		})
	}

	return texts
}

// Every answer the library can fail on is told in its own words, and a fault
// that will not pass says so.
func TestEveryRevocationFailureHasItsReason(t *testing.T) {
	texts := libraryTexts(t)
	qt.Assert(t, qt.IsTrue(len(texts) >= 15), qt.Commentf("%d texts", len(texts)))
	for _, s := range []ocsp.ResponseStatus{
		ocsp.Malformed, ocsp.InternalError, ocsp.TryLater, ocsp.SignatureRequired, ocsp.Unauthorized,
	} {
		texts = append(texts, "OCSP response cannot be accepted: "+ocsp.ResponseError{Status: s}.Error())
	}
	texts = append(texts, "OCSP response cannot be accepted: ocsp: bad OCSP response: no response matching the supplied certificate")
	for _, text := range texts {
		qt.Check(t, qt.Not(qt.Equals(revocationReason(errors.New(text)), revocationGeneral)), qt.Commentf("%q", text))
	}

	for text, words := range map[string]string{
		ocsp.ResponseError{Status: ocsp.Unauthorized}.Error():       `answered "unauthorized"`,
		ocsp.ResponseError{Status: ocsp.TryLater}.Error():           "try again later",
		"no response matching the supplied certificate":             "about another certificate",
		"certificate has no OCSP responder URL":                     "trying again will not help",
		"AIA OCSP responder URL is not on the configured allowlist": "trying again will not help",
		"OCSP responder returned unknown certificate status":        "trying again will not help",
	} {
		qt.Check(t, qt.StringContains(revocationReason(errors.New(text)), words), qt.Commentf("%q", text))
	}
}
