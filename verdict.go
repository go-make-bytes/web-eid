package webeid

import (
	"errors"
	"strings"

	"azugo.io/azugo"

	"github.com/gmb-lib/go-web-eid/exceptions"
)

// cardError is the library's error, embedded under a name that leaves Error free.
type cardError = exceptions.Error

// verdict is an outcome of a card check that carries its own code in the answer,
// err:webeid:<reason>. A caller tells it by that from a refusal of the call
// itself, which may have the same status.
type verdict struct{ *cardError }

// ErrorCode is the library's code in the platform's form.
func (v verdict) ErrorCode() string {
	words := strings.Split(strings.ToLower(v.Code), "_")
	for i := 1; i < len(words); i++ {
		if words[i] != "" {
			words[i] = strings.ToUpper(words[i][:1]) + words[i][1:]
		}
	}

	return "err:webeid:" + strings.Join(words, "")
}

// codeVerdicts has next answer a card check's outcome with its code.
func codeVerdicts(next func(*azugo.Context, error) bool) func(*azugo.Context, error) bool {
	return func(ctx *azugo.Context, err error) bool {
		var e *exceptions.Error
		if errors.As(err, &e) {
			err = verdict{e}
		}

		return next(ctx, err)
	}
}
