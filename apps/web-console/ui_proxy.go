package webconsole

import (
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
)

// NewConsoleUI creates the boundary to a private Next.js process. Requests
// for protected data and mutations remain on the controller's public origin.
func NewConsoleUI(origin string) (http.Handler, error) {
	if origin == "" {
		return nil, nil
	}
	target, err := url.Parse(origin)
	if err != nil || target.Hostname() == "" || (target.Scheme != "http" && target.Scheme != "https") ||
		target.User != nil || (target.Path != "" && target.Path != "/") || target.RawQuery != "" || target.ForceQuery || target.Fragment != "" {
		return nil, errors.New("console UI origin must be an HTTP or HTTPS origin without credentials or a path")
	}
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.SetXForwarded()
			r.Out.Header.Del("Cookie")
			r.Out.Header.Del("Authorization")
		},
		ModifyResponse: func(r *http.Response) error {
			r.Header.Del("Set-Cookie")
			r.Header.Del("Content-Security-Policy")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "console UI unavailable", http.StatusBadGateway)
		},
	}, nil
}

func RegisterConsoleUI(mux *http.ServeMux, next http.Handler) {
	shell := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path == "/console/api" || path == "/console/exports" || strings.HasPrefix(path, "/console/api/") ||
			strings.HasPrefix(path, "/console/exports/") || strings.HasPrefix(path, "/console/assets/") {
			http.NotFound(w, r)
			return
		}
		if next == nil {
			http.Error(w, "console UI is not configured", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin")
		// Next reads the request policy to nonce its inline Flight scripts. The
		// browser gets the same policy from the controller's response.
		if !strings.HasPrefix(path, "/_next/") && path != "/favicon.ico" {
			nonce := rand.Text()
			policy := "default-src 'none'; script-src 'self' 'nonce-" + nonce + "'; " +
				"style-src 'self' 'nonce-" + nonce + "'; style-src-attr 'unsafe-inline'; " +
				"font-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
			r = r.Clone(r.Context())
			r.Header.Set("X-Nonce", nonce)
			r.Header.Set("Content-Security-Policy", policy)
			w.Header().Set("Content-Security-Policy", policy)
		}
		next.ServeHTTP(w, r)
	})
	mux.Handle("GET /console", shell)
	mux.Handle("GET /console/{path...}", shell)
	mux.Handle("GET /signed-out", shell)
	mux.Handle("GET /_next/{path...}", shell)
	mux.Handle("GET /favicon.ico", shell)
}
