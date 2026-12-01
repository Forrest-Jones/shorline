// Package netscan probes TLS and SSH endpoints the operator is authorized to test.
// It performs ordinary client handshakes only: no exploitation, no fuzzing.
package netscan

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Forrest-Jones/shorline/internal/certscan"
	"github.com/Forrest-Jones/shorline/internal/kb"
	"github.com/Forrest-Jones/shorline/internal/model"
)

// TLSResult summarizes a TLS endpoint (also used for the CBOM protocol asset).
type TLSResult struct {
	Target            string   `json:"target"`
	Versions          []string `json:"versions"`
	NegotiatedVersion string   `json:"negotiatedVersion"`
	NegotiatedCipher  string   `json:"negotiatedCipher"`
	NegotiatedGroup   string   `json:"negotiatedGroup"`
	HybridGroups      []string `json:"hybridGroups"`
	TLS12Ciphers      []string `json:"tls12Ciphers,omitempty"`
	Error             string   `json:"error,omitempty"`
}

// Options for network probes.
type Options struct {
	Timeout     time.Duration
	EnumCiphers bool
	ServerName  string
}

var versionNames = map[uint16]string{tls.VersionTLS10: "TLS 1.0", tls.VersionTLS11: "TLS 1.1", tls.VersionTLS12: "TLS 1.2", tls.VersionTLS13: "TLS 1.3"}

// HybridGroups probed individually.
var HybridGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}

func dialTLS(target string, cfg *tls.Config, to time.Duration) (*tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(context.Background(), to)
	defer cancel()
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: to}, Config: cfg}
	c, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	st := c.(*tls.Conn).ConnectionState()
	return &st, nil
}

func baseCfg(target string, opt Options) *tls.Config {
	sn := opt.ServerName
	if sn == "" {
		sn, _, _ = net.SplitHostPort(target)
	}
	// Inventory only: we record the chain rather than validate it.
	return &tls.Config{ServerName: sn, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10} //nolint:gosec
}

// ScanTLS probes one host:port.
func ScanTLS(target string, opt Options) (TLSResult, []model.Finding) {
	if opt.Timeout == 0 {
		opt.Timeout = 8 * time.Second
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "443")
	}
	res := TLSResult{Target: target}
	var out []model.Finding
	st, err := dialTLS(target, baseCfg(target, opt), opt.Timeout)
	if err != nil {
		res.Error = err.Error()
		return res, nil
	}
	res.NegotiatedVersion = versionNames[st.Version]
	res.NegotiatedCipher = tls.CipherSuiteName(st.CipherSuite)
	res.NegotiatedGroup = st.CurveID.String()

	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13} {
		c := baseCfg(target, opt)
		c.MinVersion, c.MaxVersion = v, v
		if _, err := dialTLS(target, c, opt.Timeout); err == nil {
			res.Versions = append(res.Versions, versionNames[v])
		}
	}
	for _, g := range HybridGroups {
		c := baseCfg(target, opt)
		c.MinVersion = tls.VersionTLS13
		c.CurvePreferences = []tls.CurveID{g}
		if s, err := dialTLS(target, c, opt.Timeout); err == nil && s.CurveID == g {
			res.HybridGroups = append(res.HybridGroups, g.String())
		}
	}
	if opt.EnumCiphers {
		for _, cs := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			if len(cs.SupportedVersions) == 1 && cs.SupportedVersions[0] == tls.VersionTLS13 {
				continue
			}
			c := baseCfg(target, opt)
			c.MaxVersion = tls.VersionTLS12
			c.CipherSuites = []uint16{cs.ID}
			if _, err := dialTLS(target, c, opt.Timeout); err == nil {
				res.TLS12Ciphers = append(res.TLS12Ciphers, cs.Name)
			}
		}
	}

	loc := model.Location{Target: target}
	mk := func(rule, an, title string, conf string, details map[string]string) model.Finding {
		a := kb.Lookup(an)
		f := model.Finding{RuleID: rule, Category: model.CatNetwork, Title: title, Algorithm: an, Primitive: a.Primitive, Confidence: conf,
			QuantumStatus: a.Status, Replacement: a.Replacement, Standards: a.Standards, Location: loc, Details: details, Snippet: title}
		if f.Details == nil {
			f.Details = map[string]string{}
		}
		f.Details["protocol"] = "tls"
		f.ComputeFingerprint()
		return f
	}
	det := map[string]string{"negotiatedVersion": res.NegotiatedVersion, "negotiatedCipher": res.NegotiatedCipher, "negotiatedGroup": res.NegotiatedGroup,
		"versions": strings.Join(res.Versions, ", "), "hybridGroups": strings.Join(res.HybridGroups, ", ")}
	if len(res.HybridGroups) > 0 {
		out = append(out, mk("NET-TLS-HYBRID-PQC", "X25519MLKEM768", "TLS supports hybrid post-quantum key exchange ("+strings.Join(res.HybridGroups, ", ")+")", "high", det))
	} else {
		kx := "ECDH"
		if strings.Contains(strings.ToLower(res.NegotiatedGroup), "x25519") {
			kx = "X25519"
		}
		f := mk("NET-TLS-NO-PQC-KEX", kx, "TLS key exchange is quantum-vulnerable (no ML-KEM hybrid group accepted)", "high", det)
		out = append(out, f)
	}
	for _, v := range res.Versions {
		if v == "TLS 1.0" || v == "TLS 1.1" {
			out = append(out, mk("NET-TLS-LEGACY-VERSION", "Legacy-TLS", "Server accepts "+v, "high", map[string]string{"version": v}))
		}
	}
	if !contains(res.Versions, "TLS 1.3") {
		out = append(out, mk("NET-TLS-NO-TLS13", "Legacy-TLS", "Server does not support TLS 1.3 (hybrid PQC key exchange requires TLS 1.3)", "high", nil))
	}
	for _, c := range res.TLS12Ciphers {
		switch {
		case strings.HasPrefix(c, "TLS_RSA_"):
			out = append(out, mk("NET-TLS-RSA-KEX", "RSA", "RSA key transport cipher (no forward secrecy; highest harvest-now-decrypt-later exposure): "+c, "high", map[string]string{"cipher": c, "offeredOnly": "true"}))
		case strings.Contains(c, "3DES"):
			out = append(out, mk("NET-TLS-WEAK-CIPHER", "3DES", "Weak cipher suite: "+c, "high", map[string]string{"cipher": c, "offeredOnly": "true"}))
		case strings.Contains(c, "RC4"):
			out = append(out, mk("NET-TLS-WEAK-CIPHER", "RC4", "Weak cipher suite: "+c, "high", map[string]string{"cipher": c, "offeredOnly": "true"}))
		}
	}
	for i, c := range st.PeerCertificates {
		for _, f := range certscan.CertFindings("", 0, c, certscan.Options{Now: time.Now()}, "TLS") {
			f.Location = loc
			f.Category = model.CatNetwork
			f.RuleID = "NET-" + f.RuleID
			f.Details["chainPosition"] = fmt.Sprint(i)
			f.Details["protocol"] = "tls"
			f.ComputeFingerprint()
			out = append(out, f)
		}
	}
	return res, out
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
