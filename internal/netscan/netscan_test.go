package netscan

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func tlsServer(t *testing.T, mod func(*tls.Config)) string {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}
	if mod != nil {
		mod(cfg)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func rules(fs []string) string { return strings.Join(fs, ",") }

func TestTLSHybridSupported(t *testing.T) {
	addr := tlsServer(t, nil) // Go's default server prefers X25519MLKEM768
	res, fs := ScanTLS(addr, Options{Timeout: 3 * time.Second})
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	if len(res.HybridGroups) == 0 || res.HybridGroups[0] != "X25519MLKEM768" {
		t.Fatalf("hybrid groups %v", res.HybridGroups)
	}
	if res.NegotiatedVersion != "TLS 1.3" {
		t.Errorf("version %s", res.NegotiatedVersion)
	}
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.RuleID)
	}
	if !strings.Contains(rules(ids), "NET-TLS-HYBRID-PQC") || !strings.Contains(rules(ids), "NET-CERT-ECDSA") {
		t.Fatalf("rules %v", ids)
	}
}

func TestTLSClassicalOnlyAndLegacy(t *testing.T) {
	addr := tlsServer(t, func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
		c.MinVersion = tls.VersionTLS10
		c.MaxVersion = tls.VersionTLS12
	})
	res, fs := ScanTLS(addr, Options{Timeout: 3 * time.Second, EnumCiphers: true})
	if len(res.HybridGroups) != 0 {
		t.Fatalf("unexpected hybrid %v", res.HybridGroups)
	}
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.RuleID+"/"+f.Algorithm)
	}
	s := rules(ids)
	for _, want := range []string{"NET-TLS-NO-PQC-KEX/X25519", "NET-TLS-LEGACY-VERSION/Legacy-TLS", "NET-TLS-NO-TLS13/Legacy-TLS"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in %s", want, s)
		}
	}
	if len(res.TLS12Ciphers) == 0 {
		t.Error("no TLS 1.2 ciphers enumerated")
	}
}

func TestTLSUnreachable(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	res, fs := ScanTLS(addr, Options{Timeout: time.Second})
	if res.Error == "" || len(fs) != 0 {
		t.Fatalf("expected error, got %+v %v", res, fs)
	}
}

func kexinit(lists ...string) []byte {
	p := []byte{20}
	p = append(p, make([]byte, 16)...)
	for i := 0; i < 10; i++ {
		s := ""
		if i < len(lists) {
			s = lists[i]
		}
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(s)))
		p = append(p, l[:]...)
		p = append(p, s...)
	}
	p = append(p, 0, 0, 0, 0, 0)
	return p
}

func fakeSSH(t *testing.T, payload []byte) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_10.0 fake\r\n"))
		pad := 8 - (len(payload)+5)%8
		if pad < 4 {
			pad += 8
		}
		var h [5]byte
		binary.BigEndian.PutUint32(h[:4], uint32(len(payload)+pad+1))
		h[4] = byte(pad)
		_, _ = c.Write(append(append(h[:], payload...), make([]byte, pad)...))
		buf := make([]byte, 256)
		_, _ = c.Read(buf)
	}()
	return ln.Addr().String()
}

func TestParseKexInit(t *testing.T) {
	l, err := ParseKexInit(kexinit("mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519,rsa-sha2-512", "aes256-gcm@openssh.com", "aes256-gcm@openssh.com", "hmac-sha2-256"))
	if err != nil {
		t.Fatal(err)
	}
	if l[0][0] != "mlkem768x25519-sha256" || l[1][1] != "rsa-sha2-512" || l[4][0] != "hmac-sha2-256" || l[9] != nil {
		t.Fatalf("%v", l)
	}
	if _, err := ParseKexInit([]byte{21, 0}); err == nil {
		t.Error("expected error for non-KEXINIT")
	}
	if _, err := ParseKexInit(kexinit("x")[:25]); err == nil {
		t.Error("expected error for truncated")
	}
}

func TestReadKexInitFake(t *testing.T) {
	addr := fakeSSH(t, kexinit("sntrup761x25519-sha512@openssh.com,curve25519-sha256,diffie-hellman-group14-sha1", "ssh-ed25519", "3des-cbc,aes128-ctr", "aes128-ctr", "hmac-sha1"))
	res, err := ReadKexInit(addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if res.Banner != "SSH-2.0-OpenSSH_10.0 fake" || len(res.PQCKex) != 1 || res.PQCKex[0] != "sntrup761x25519-sha512@openssh.com" {
		t.Fatalf("%+v", res)
	}
}

// Real SSH server (x/crypto/ssh) to exercise host-key capture end to end.
func realSSH(t *testing.T, kex []string) string {
	_, edpriv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(edpriv)
	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	esigner, _ := ssh.NewSignerFromKey(ek)
	cfg := &ssh.ServerConfig{NoClientAuth: false, PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, net.ErrClosed }}
	cfg.KeyExchanges = kex
	cfg.AddHostKey(signer)
	cfg.AddHostKey(esigner)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _, _, _ = ssh.NewServerConn(c, cfg); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func TestScanSSHReal(t *testing.T) {
	addr := realSSH(t, []string{"mlkem768x25519-sha256", "curve25519-sha256"})
	res, fs := ScanSSH(addr, Options{Timeout: 3 * time.Second})
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	got := map[string]int{}
	for _, f := range fs {
		got[f.RuleID+"/"+f.Algorithm] = f.KeySize
	}
	if _, ok := got["NET-SSH-HYBRID-PQC/mlkem768x25519"]; !ok {
		t.Errorf("no PQC kex finding: %v (kex %v)", got, res.Kex)
	}
	if got["NET-SSH-HOSTKEY-EDDSA/EdDSA"] != 255 || got["NET-SSH-HOSTKEY-ECDSA/ECDSA"] != 384 {
		t.Errorf("host keys: %v", got)
	}

	addr2 := realSSH(t, []string{"curve25519-sha256"})
	_, fs2 := ScanSSH(addr2, Options{Timeout: 3 * time.Second})
	found := false
	for _, f := range fs2 {
		if f.RuleID == "NET-SSH-NO-PQC-KEX" {
			found = true
		}
	}
	if !found {
		t.Error("expected NET-SSH-NO-PQC-KEX")
	}
}
