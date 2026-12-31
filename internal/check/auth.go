package check

import (
	"fmt"
	"net/http"
	"net/textproto"
	"sort"
	"strings"
)

// Authenticated checks exist for staging environments that sit behind a
// login wall, a basic-auth prompt or a platform protection bypass
// (Vercel, Cloudflare Access and similar): without credentials the scan
// only ever sees the challenge page, and every finding describes that
// page instead of the application.
//
// The user supplies whole headers ("Authorization: Bearer ...",
// "CF-Access-Client-Id: ...") rather than a user name and password, so
// one mechanism covers basic auth, bearer tokens, cookies and platform
// bypass headers. Values are treated as secrets: they are never written
// to the report, and they are stripped before any redirect that leaves
// the target host or downgrades HTTPS to HTTP. Go's client already
// strips Authorization and Cookie on cross-host redirects, but it does
// not strip custom headers such as a platform bypass token, which is
// exactly the kind of value this feature carries.

// headersThatCannotBeSet are controlled by the HTTP client itself.
// Accepting them here would silently do nothing (Host) or corrupt the
// request framing, so they are rejected with a next step instead.
var headersThatCannotBeSet = map[string]bool{
	"Host":              true,
	"Content-Length":    true,
	"Transfer-Encoding": true,
	"Connection":        true,
	"Trailer":           true,
	"Upgrade":           true,
}

// ParseHeader parses one "Name: Value" header supplied by the user.
// The returned error never echoes the value, which may be a secret.
func ParseHeader(raw string) (name, value string, err error) {
	name, value, ok := strings.Cut(raw, ":")
	name = strings.TrimSpace(name)
	value = strings.TrimSpace(value)
	if !ok || name == "" || value == "" {
		return "", "", fmt.Errorf("header must be in the form \"Name: Value\" with a non-empty name and value")
	}
	if !validHeaderName(name) {
		return "", "", fmt.Errorf("invalid header name %q: use letters, digits and hyphens, for example Authorization", name)
	}
	if strings.ContainsAny(value, "\r\n") || hasControlChars(value) {
		return "", "", fmt.Errorf("header %s has a value with control characters; check for a pasted line break", name)
	}
	name = textproto.CanonicalMIMEHeaderKey(name)
	if headersThatCannotBeSet[name] {
		return "", "", fmt.Errorf("header %s cannot be set: it is controlled by the HTTP client; remove it and keep only credential headers such as Authorization or Cookie", name)
	}
	return name, value, nil
}

func validHeaderName(name string) bool {
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", r):
		default:
			return false
		}
	}
	return name != ""
}

func hasControlChars(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// applyHeaders copies the user's headers onto a request. A user-supplied
// User-Agent wins over the tool's own, which is already set by then.
func applyHeaders(req *http.Request, headers http.Header) {
	for name, values := range headers {
		req.Header.Del(name)
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
}

// stripHeadersOnRedirect removes the user's headers from a redirect
// request that leaves the original host or downgrades HTTPS to HTTP,
// so a staging credential is never forwarded to a third party or sent
// in clear text because the target redirected.
func stripHeadersOnRedirect(req *http.Request, via []*http.Request, headers http.Header) {
	if len(headers) == 0 || len(via) == 0 {
		return
	}
	origin := via[0].URL
	downgrade := origin.Scheme == "https" && req.URL.Scheme == "http"
	if req.URL.Host != origin.Host || downgrade {
		for name := range headers {
			req.Header.Del(name)
		}
	}
}

// authenticatedFinding reports that custom headers were sent, naming the
// headers but never their values, so a shared report shows the scan was
// authenticated without carrying the credential with it.
func authenticatedFinding(headers http.Header, status int) []Finding {
	if len(headers) == 0 {
		return nil
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	detail := fmt.Sprintf("Sent %d custom header(s) (%s) to the target host only; values are not recorded in this report, and the headers are stripped on any redirect to another host or from HTTPS to HTTP.",
		len(names), strings.Join(names, ", "))
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		detail += fmt.Sprintf(" The target still answered %d, so these findings describe the challenge page, not the application behind it; check the credential and try again.", status)
	}
	return []Finding{{
		ID: "auth.headers", Severity: SeverityInfo, Passed: true,
		Title: "Authenticated request", Detail: detail,
	}}
}
