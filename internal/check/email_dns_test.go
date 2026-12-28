package check

import (
	"context"
	"testing"
)

func emailFindings(records map[string][]string) map[string]Finding {
	byID := map[string]Finding{}
	for _, f := range checkEmailDNS(context.Background(), "example.com", fakeDNS(records), nil) {
		byID[f.ID] = f
	}
	return byID
}

func TestCheckEmailDNSTLSRPTAndBIMI(t *testing.T) {
	byID := emailFindings(map[string][]string{
		"_smtp._tls.example.com":    {"v=TLSRPTv1; rua=mailto:tls-reports@example.com"},
		"default._bimi.example.com": {"v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem"},
	})
	if f := byID["dns.tls-rpt"]; !f.Passed {
		t.Errorf("valid TLS-RPT should pass: %+v", f)
	}
	if f := byID["dns.bimi"]; !f.Passed {
		t.Errorf("valid BIMI should pass: %+v", f)
	}

	byID = emailFindings(map[string][]string{
		"_smtp._tls.example.com": {"v=TLSRPTv1; rua=https://example.com/tls-reports,mailto:tls@example.com"},
	})
	if f := byID["dns.tls-rpt"]; !f.Passed {
		t.Errorf("TLS-RPT with https rua should pass: %+v", f)
	}
}

func TestCheckEmailDNSMissingTLSRPTAndBIMI(t *testing.T) {
	byID := emailFindings(nil)
	if f := byID["dns.tls-rpt"]; f.Passed || f.Severity != SeverityLow {
		t.Errorf("missing TLS-RPT should be a low failure: %+v", f)
	}
	// BIMI is optional brand inventory, never a scored failure.
	if f := byID["dns.bimi"]; !f.Passed || f.Severity != SeverityInfo {
		t.Errorf("missing BIMI should be informational: %+v", f)
	}
}

func TestCheckEmailDNSMalformedRecords(t *testing.T) {
	cases := []struct {
		name    string
		records map[string][]string
		id      string
	}{
		{"tls-rpt without rua", map[string][]string{
			"_smtp._tls.example.com": {"v=TLSRPTv1"},
		}, "dns.tls-rpt"},
		{"tls-rpt with unusable rua", map[string][]string{
			"_smtp._tls.example.com": {"v=TLSRPTv1; rua=ftp://example.com/reports"},
		}, "dns.tls-rpt"},
		{"bimi logo over http", map[string][]string{
			"default._bimi.example.com": {"v=BIMI1; l=http://example.com/logo.svg"},
		}, "dns.bimi"},
		{"bimi authority over http", map[string][]string{
			"default._bimi.example.com": {"v=BIMI1; l=https://example.com/logo.svg; a=http://example.com/vmc.pem"},
		}, "dns.bimi"},
	}
	for _, tc := range cases {
		if f := emailFindings(tc.records)[tc.id]; f.Passed {
			t.Errorf("%s should not pass: %+v", tc.name, f)
		}
	}

	byID := emailFindings(map[string][]string{
		"default._bimi.example.com": {"v=BIMI1; l=;"},
	})
	if f := byID["dns.bimi"]; !f.Passed {
		t.Errorf("explicit BIMI opt-out should pass: %+v", f)
	}
}

func TestEmailDNSReadsApexBehindWWW(t *testing.T) {
	records := map[string][]string{
		"example.com":            {"v=spf1 -all"},
		"_dmarc.example.com":     {"v=DMARC1; p=reject"},
		"_smtp._tls.example.com": {"v=TLSRPTv1; rua=mailto:tls@example.com"},
	}
	byID := map[string]Finding{}
	for _, f := range checkDNS(context.Background(), "www.example.com", fakeDNS(records)) {
		byID[f.ID] = f
	}
	for _, f := range checkEmailDNS(context.Background(), "www.example.com", fakeDNS(records), nil) {
		byID[f.ID] = f
	}
	for _, id := range []string{"dns.spf", "dns.dmarc", "dns.tls-rpt"} {
		if f := byID[id]; !f.Passed {
			t.Errorf("%s should be read from the apex behind www: %+v", id, f)
		}
	}
}
