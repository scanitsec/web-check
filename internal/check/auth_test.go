package check

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseHeader(t *testing.T) {
	name, value, err := ParseHeader("authorization: Bearer abc:123")
	if err != nil {
		t.Fatal(err)
	}
	if name != "Authorization" || value != "Bearer abc:123" {
		t.Errorf("ParseHeader = %q/%q, want Authorization/Bearer abc:123", name, value)
	}
	for _, raw := range []string{
		"Authorization Bearer abc", // no colon
		": Bearer abc",             // empty name
		"Authorization:",           // empty value
		"Bad Name: abc",            // space in name
		"Host: staging.example",    // controlled by the client
		"Authorization: abc\r\nX-Injected: 1",
	} {
		if _, _, err := ParseHeader(raw); err == nil {
			t.Errorf("ParseHeader(%q) should fail", raw)
		} else if strings.Contains(err.Error(), "abc") {
			t.Errorf("ParseHeader(%q) error echoes the value: %v", raw, err)
		}
	}
}

func TestRunSendsHeadersAndKeepsSecretOutOfReport(t *testing.T) {
	var seen string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get("X-Staging-Bypass")
		if seen != "s3cr3t-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	report, err := Run(context.Background(), srv.URL, Options{
		Client:    srv.Client(),
		LookupTXT: fakeDNS(nil),
		Headers:   http.Header{"X-Staging-Bypass": {"s3cr3t-token"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen != "s3cr3t-token" || report.Status != http.StatusOK {
		t.Errorf("server saw %q, status %d; want the header and 200", seen, report.Status)
	}
	encoded, _ := json.Marshal(report)
	if strings.Contains(string(encoded), "s3cr3t-token") {
		t.Errorf("report leaks the header value: %s", encoded)
	}
	found := false
	for _, f := range report.Findings {
		if f.ID == "auth.headers" {
			found = true
			if !strings.Contains(f.Detail, "X-Staging-Bypass") {
				t.Errorf("auth finding should name the header: %s", f.Detail)
			}
		}
	}
	if !found {
		t.Error("auth.headers finding missing")
	}
}

func TestRunStripsHeadersOnCrossHostRedirect(t *testing.T) {
	var leaked string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("X-Staging-Bypass")
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()
	staging := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/login", http.StatusFound)
	}))
	defer staging.Close()

	if _, err := Run(context.Background(), staging.URL, Options{
		Client:    staging.Client(),
		LookupTXT: fakeDNS(nil),
		Headers:   http.Header{"X-Staging-Bypass": {"s3cr3t-token"}},
	}); err != nil {
		t.Fatal(err)
	}
	if leaked != "" {
		t.Errorf("custom header leaked to another host: %q", leaked)
	}
}

func TestStripHeadersOnRedirect(t *testing.T) {
	headers := http.Header{"X-Staging-Bypass": {"s3cr3t-token"}}
	via, _ := http.NewRequest(http.MethodGet, "https://staging.example.com/", nil)

	sameHost, _ := http.NewRequest(http.MethodGet, "https://staging.example.com/home", nil)
	sameHost.Header.Set("X-Staging-Bypass", "s3cr3t-token")
	stripHeadersOnRedirect(sameHost, []*http.Request{via}, headers)
	if sameHost.Header.Get("X-Staging-Bypass") == "" {
		t.Error("same-host redirect should keep the header")
	}

	for _, target := range []string{
		"https://other.example.net/home",  // another host
		"http://staging.example.com/home", // HTTPS to HTTP downgrade
		"https://staging.example.com.evil.example.net/",
	} {
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("X-Staging-Bypass", "s3cr3t-token")
		stripHeadersOnRedirect(req, []*http.Request{via}, headers)
		if req.Header.Get("X-Staging-Bypass") != "" {
			t.Errorf("redirect to %s kept the credential header", target)
		}
	}
}

func TestAuthenticatedFindingStillChallenged(t *testing.T) {
	findings := authenticatedFinding(http.Header{"Authorization": {"Bearer x"}}, http.StatusUnauthorized)
	if len(findings) != 1 || !strings.Contains(findings[0].Detail, "401") {
		t.Errorf("expected a 401 note, got %+v", findings)
	}
	if got := authenticatedFinding(nil, http.StatusOK); got != nil {
		t.Errorf("no headers should mean no finding, got %+v", got)
	}
}

func TestActiveProbesCarryHeaders(t *testing.T) {
	probeHeaders := map[string]string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probeHeaders[r.URL.Path] = r.Header.Get("X-Staging-Bypass")
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if _, err := Run(context.Background(), srv.URL, Options{
		Client:    srv.Client(),
		LookupTXT: fakeDNS(nil),
		Active:    true,
		Headers:   http.Header{"X-Staging-Bypass": {"s3cr3t-token"}},
	}); err != nil {
		t.Fatal(err)
	}
	if probeHeaders["/.env"] != "s3cr3t-token" {
		t.Errorf("active probe /.env saw %q, want the staging header", probeHeaders["/.env"])
	}
}
