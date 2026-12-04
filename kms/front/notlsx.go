//go:build !tlsx

package front

import (
	"errors"
	"net/http"
)

// TLSX reports whether this build has tlsx (go build -tags tlsx): TLS-PSK and SAEX.
const TLSX = false

// PSK needs a build with -tags tlsx; this one has no TLS-PSK code.
func PSK(string, string, http.Handler) (func() error, error) {
	return nil, errors.New("PSK_LISTEN: this build has no TLS-PSK support (build with -tags tlsx)")
}

// SAEX needs tlsx: builds with -tags tlsx only.
func SAEX(string, string, string, string, http.Handler) (func() error, error) {
	return nil, errors.New("TLS_IMPL=tlsx: this build has no tlsx (build with -tags tlsx)")
}
