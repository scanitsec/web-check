package check

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// redirectChain records every hop the client followed.
type redirectChain struct{ hops []string }

func (c *redirectChain) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("too many redirects")
	}
	c.hops = append(c.hops, req.URL.String())
	return nil
}

func checkRedirects(chain *redirectChain, start, final string) []Finding {
	downgrade := false
	prev := start
	for _, hop := range append(chain.hops, final) {
		if strings.HasPrefix(prev, "https://") && strings.HasPrefix(hop, "http://") {
			downgrade = true
		}
		prev = hop
	}
	if downgrade {
		return []Finding{{
			ID: "transport.redirect-downgrade", Severity: SeverityHigh, Passed: false,
			Title:  "Redirect downgrades HTTPS to HTTP",
			Detail: "The redirect chain drops from HTTPS to plain HTTP, exposing the session. Chain: " + strings.Join(append([]string{start}, chain.hops...), " -> "),
		}}
	}
	detail := "No redirects."
	if len(chain.hops) > 0 {
		detail = fmt.Sprintf("%d redirect(s), no downgrade: %s", len(chain.hops),
			strings.Join(append([]string{start}, chain.hops...), " -> "))
	}
	return []Finding{{
		ID: "transport.redirects", Severity: SeverityInfo, Passed: true,
		Title: "Redirect chain", Detail: detail,
	}}
}

// checkHTTPUpgrade probes the plain HTTP version and expects a redirect
// to HTTPS. Skipped when the target already is HTTP. The user's custom
// headers are deliberately not sent here: this probe travels in clear
// text, and a staging credential must never do that.
func checkHTTPUpgrade(ctx context.Context, client *http.Client, final *url.URL, timeout time.Duration) []Finding {
	if final.Scheme != "https" || net.ParseIP(final.Hostname()) != nil {
		return nil
	}
	probe := *final
	probe.Scheme = "http"
	probe.Path = "/"
	probe.RawQuery = ""
	noFollow := *client
	noFollow.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, probe.String(), nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := noFollow.Do(req)
	if err != nil {
		return []Finding{{
			ID: "transport.http-upgrade", Severity: SeverityInfo, Passed: true,
			Title: "HTTP upgrade", Detail: "Plain HTTP does not answer, so there is nothing to downgrade to.",
		}}
	}
	defer resp.Body.Close()
	location := resp.Header.Get("Location")
	if resp.StatusCode >= 300 && resp.StatusCode < 400 && strings.HasPrefix(location, "https://") {
		return []Finding{{
			ID: "transport.http-upgrade", Severity: SeverityInfo, Passed: true,
			Title: "HTTP upgrade", Detail: "HTTP redirects to HTTPS (" + location + ").",
		}}
	}
	return []Finding{{
		ID: "transport.http-upgrade", Severity: SeverityMedium, Passed: false,
		Title:  "HTTP does not redirect to HTTPS",
		Detail: fmt.Sprintf("http://%s/ answered %d without sending visitors to HTTPS, so the first request travels in clear text.", final.Host, resp.StatusCode),
	}}
}

var weakCiphers = []string{"RC4", "3DES", "DES_CBC", "NULL", "EXPORT", "MD5"}

func checkTLSDetail(state *tls.ConnectionState, host string) []Finding {
	if state == nil {
		return nil
	}
	var out []Finding
	cipher := tls.CipherSuiteName(state.CipherSuite)
	weak := false
	for _, w := range weakCiphers {
		if strings.Contains(cipher, w) {
			weak = true
		}
	}
	sev, passed := SeverityInfo, true
	detail := "Negotiated cipher: " + cipher + "."
	if weak {
		sev, passed = SeverityHigh, false
		detail = "Weak cipher negotiated: " + cipher + ". Disable RC4, 3DES and NULL ciphers."
	}
	out = append(out, Finding{ID: "transport.cipher", Severity: sev, Passed: passed, Title: "TLS cipher", Detail: detail})

	if len(state.PeerCertificates) == 0 {
		return out
	}
	cert := state.PeerCertificates[0]
	if cert.Issuer.String() == cert.Subject.String() {
		out = append(out, Finding{
			ID: "transport.cert-self-signed", Severity: SeverityHigh, Passed: false,
			Title:  "Self-signed certificate",
			Detail: "Issuer and subject are the same (" + cert.Subject.CommonName + "), so browsers cannot trust this certificate.",
		})
	}
	if err := cert.VerifyHostname(host); err != nil {
		out = append(out, Finding{
			ID: "transport.cert-hostname", Severity: SeverityHigh, Passed: false,
			Title:  "Certificate hostname mismatch",
			Detail: fmt.Sprintf("Certificate does not cover %s: %v", host, err),
		})
	} else {
		out = append(out, Finding{
			ID: "transport.cert-hostname", Severity: SeverityInfo, Passed: true,
			Title: "Certificate hostname", Detail: "Certificate covers " + host + ".",
		})
	}
	if len(state.VerifiedChains) == 0 {
		out = append(out, Finding{
			ID: "transport.cert-chain", Severity: SeverityMedium, Passed: false,
			Title:  "Certificate chain not verified",
			Detail: "No verified chain to a trusted root was presented; intermediates may be missing.",
		})
	} else {
		out = append(out, Finding{
			ID: "transport.cert-chain", Severity: SeverityInfo, Passed: true,
			Title: "Certificate chain", Detail: fmt.Sprintf("Verified chain with %d certificate(s).", len(state.VerifiedChains[0])),
		})
	}
	return out
}

var dkimSelectors = []string{"default", "google", "selector1", "selector2", "k1", "mail", "s1", "s2", "dkim", "smtp"}

func checkEmailDNS(ctx context.Context, host string, lookupTXT func(ctx context.Context, name string) ([]string, error), doh func(ctx context.Context, name, recordType string) (bool, []string, error)) []Finding {
	host = dnsHost(host)
	if host == "" || net.ParseIP(host) != nil {
		return nil
	}
	var out []Finding
	var found []string
	for _, selector := range dkimSelectors {
		records, _ := lookupTXT(ctx, selector+"._domainkey."+host)
		if rec := findRecord(records, "v=dkim1"); rec != "" {
			found = append(found, selector)
		}
	}
	if len(found) > 0 {
		out = append(out, Finding{
			ID: "dns.dkim", Severity: SeverityInfo, Passed: true,
			Title: "DKIM record", Detail: "DKIM selector(s) found: " + strings.Join(found, ", ") + ".",
		})
	} else {
		out = append(out, Finding{
			ID: "dns.dkim", Severity: SeverityLow, Passed: false,
			Title:  "No DKIM selector found",
			Detail: "None of the common selectors (" + strings.Join(dkimSelectors, ", ") + ") publishes a DKIM key, so receivers cannot verify signed mail. A custom selector would not be seen here.",
		})
	}

	records, _ := lookupTXT(ctx, "_mta-sts."+host)
	if rec := findRecord(records, "v=stsv1"); rec != "" {
		out = append(out, Finding{
			ID: "dns.mta-sts", Severity: SeverityInfo, Passed: true,
			Title: "MTA-STS record", Detail: "MTA-STS policy advertised: " + rec,
		})
	} else {
		out = append(out, Finding{
			ID: "dns.mta-sts", Severity: SeverityLow, Passed: false,
			Title:  "MTA-STS missing",
			Detail: "No _mta-sts TXT record, so sending servers may deliver over plain SMTP when STARTTLS fails.",
		})
	}

	records, _ = lookupTXT(ctx, "_smtp._tls."+host)
	if rec := findRecord(records, "v=tlsrptv1"); rec != "" {
		if rua := recordTags(rec)["rua"]; validReportURI(rua) {
			out = append(out, Finding{
				ID: "dns.tls-rpt", Severity: SeverityInfo, Passed: true,
				Title: "TLS-RPT record", Detail: "SMTP TLS reports go to " + rua + ".",
			})
		} else {
			out = append(out, Finding{
				ID: "dns.tls-rpt", Severity: SeverityLow, Passed: false,
				Title:  "TLS-RPT record has no report destination",
				Detail: "The _smtp._tls record has no usable rua (a mailto: or https: URI), so TLS failure reports have nowhere to go: " + rec,
			})
		}
	} else {
		out = append(out, Finding{
			ID: "dns.tls-rpt", Severity: SeverityLow, Passed: false,
			Title:  "TLS-RPT missing",
			Detail: "No _smtp._tls TXT record, so nobody reports STARTTLS failures or downgrade attempts against this domain. TLS-RPT is the reporting half of MTA-STS.",
		})
	}

	// BIMI is a brand indicator, not a security control: it needs DMARC
	// enforcement and usually a paid certificate, so absence is reported
	// for inventory and never scored. A published record is validated.
	records, _ = lookupTXT(ctx, "default._bimi."+host)
	if rec := findRecord(records, "v=bimi1"); rec != "" {
		tags := recordTags(rec)
		switch logo, authority := tags["l"], tags["a"]; {
		case logo == "" && authority == "":
			out = append(out, Finding{
				ID: "dns.bimi", Severity: SeverityInfo, Passed: true,
				Title: "BIMI declined", Detail: "The default._bimi record opts out explicitly (empty l=), so no logo is expected in inboxes.",
			})
		case !isHTTPSURL(logo):
			out = append(out, Finding{
				ID: "dns.bimi", Severity: SeverityLow, Passed: false,
				Title:  "BIMI record is malformed",
				Detail: "The l= tag must be an https: URL to the SVG logo, or empty to decline: " + rec,
			})
		case authority != "" && !isHTTPSURL(authority):
			out = append(out, Finding{
				ID: "dns.bimi", Severity: SeverityLow, Passed: false,
				Title:  "BIMI record is malformed",
				Detail: "The a= tag must be an https: URL to the authority evidence (VMC/CMC): " + rec,
			})
		default:
			detail := "BIMI logo published: " + logo + "."
			if authority != "" {
				detail += " Authority evidence: " + authority + "."
			}
			out = append(out, Finding{
				ID: "dns.bimi", Severity: SeverityInfo, Passed: true,
				Title: "BIMI record", Detail: detail,
			})
		}
	} else {
		out = append(out, Finding{
			ID: "dns.bimi", Severity: SeverityInfo, Passed: true,
			Title: "BIMI not published", Detail: "No default._bimi record. BIMI is optional and unscored; it shows a logo in supporting inboxes once DMARC is at quarantine or reject.",
		})
	}

	if doh != nil {
		if _, answers, err := doh(ctx, host, "CAA"); err == nil {
			if len(answers) > 0 {
				out = append(out, Finding{
					ID: "dns.caa", Severity: SeverityInfo, Passed: true,
					Title: "CAA record", Detail: "Certificate issuance restricted by CAA: " + strings.Join(answers, "; "),
				})
			} else {
				out = append(out, Finding{
					ID: "dns.caa", Severity: SeverityLow, Passed: false,
					Title:  "CAA record missing",
					Detail: "Any certificate authority may issue certificates for this domain. A CAA record limits issuance to the CAs you actually use.",
				})
			}
		}
		if authenticated, _, err := doh(ctx, host, "DS"); err == nil {
			if authenticated {
				out = append(out, Finding{
					ID: "dns.dnssec", Severity: SeverityInfo, Passed: true,
					Title: "DNSSEC", Detail: "DNS answers are authenticated (AD flag set).",
				})
			} else {
				out = append(out, Finding{
					ID: "dns.dnssec", Severity: SeverityLow, Passed: false,
					Title:  "DNSSEC not validated",
					Detail: "DNS answers came back without authentication, so responses can be spoofed between resolver and authoritative server.",
				})
			}
		}
	}
	return out
}

// dohQuery asks Cloudflare DNS-over-HTTPS, used for record types the
// standard resolver does not expose (CAA, DS). Returns the AD flag and
// answer data.
func dohQuery(ctx context.Context, name, recordType string) (bool, []string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	url := "https://cloudflare-dns.com/dns-query?name=" + url.QueryEscape(name) + "&type=" + recordType
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return false, nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return false, nil, err
	}
	var payload struct {
		AD     bool `json:"AD"`
		Answer []struct {
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return false, nil, err
	}
	var answers []string
	for _, a := range payload.Answer {
		answers = append(answers, a.Data)
	}
	return payload.AD, answers, nil
}

// recordTags parses a semicolon-separated tag=value DNS record (DMARC,
// TLS-RPT, BIMI style). Tag names are lowercased; the first occurrence
// of a tag wins.
func recordTags(record string) map[string]string {
	tags := map[string]string{}
	for _, part := range strings.Split(record, ";") {
		name, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			continue
		}
		if _, seen := tags[name]; !seen {
			tags[name] = strings.TrimSpace(value)
		}
	}
	return tags
}

// validReportURI reports whether a TLS-RPT rua value holds at least one
// usable destination. RFC 8460 allows a comma-separated list of mailto:
// and https: URIs; anything else receives no reports.
func validReportURI(rua string) bool {
	for _, uri := range strings.Split(rua, ",") {
		uri = strings.TrimSpace(uri)
		if strings.HasPrefix(strings.ToLower(uri), "mailto:") && strings.Contains(uri, "@") {
			return true
		}
		if isHTTPSURL(uri) {
			return true
		}
	}
	return false
}

func isHTTPSURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != ""
}
