package kb

import (
	"strings"
	"testing"

	"github.com/Forrest-Jones/shorline/internal/model"
)

func TestStandardsReferencesResolve(t *testing.T) {
	for name, a := range Algorithms {
		for _, s := range a.Standards {
			if _, ok := Standards[s]; !ok {
				t.Errorf("%s cites unknown standard %s", name, s)
			}
		}
		if a.Status == model.Vulnerable && a.Replacement == "" && !strings.HasPrefix(name, "LIB-") {
			t.Errorf("%s is vulnerable but has no replacement", name)
		}
	}
	for id, s := range Standards {
		if !strings.HasPrefix(s.URL, "https://") || s.Summary == "" {
			t.Errorf("standard %s incomplete", id)
		}
	}
}

func TestIR8547Dates(t *testing.T) {
	s := Standards["IR-8547"].Summary
	if !strings.Contains(s, "2030") || !strings.Contains(s, "2035") {
		t.Fatal("IR 8547 summary must state 2030 deprecation and 2035 disallowance")
	}
}

func TestSSHClassifiers(t *testing.T) {
	kex := map[string]string{"mlkem768x25519-sha256": "mlkem768x25519", "sntrup761x25519-sha512@openssh.com": "sntrup761x25519", "curve25519-sha256": "X25519",
		"ecdh-sha2-nistp256": "ECDH", "diffie-hellman-group14-sha256": "DH", "ext-info-s": ""}
	for in, want := range kex {
		if got := SSHKexStatus(in); got != want {
			t.Errorf("SSHKexStatus(%s)=%s want %s", in, got, want)
		}
	}
	hk := map[string]string{"rsa-sha2-512": "RSA-SIGNATURE", "ecdsa-sha2-nistp384": "ECDSA", "ssh-ed25519": "EdDSA", "ssh-dss": "DSA"}
	for in, want := range hk {
		if got := SSHHostKeyAlg(in); got != want {
			t.Errorf("SSHHostKeyAlg(%s)=%s want %s", in, got, want)
		}
	}
}

func TestClassicalBits(t *testing.T) {
	for _, c := range []struct {
		alg  string
		size int
		want int
	}{{"RSA", 2048, 112}, {"RSA", 3072, 128}, {"RSA", 1024, 80}, {"ECDSA", 256, 128}, {"ECDH", 384, 192}, {"AES-256", 0, 256}} {
		if got := ClassicalBits(c.alg, c.size); got != c.want {
			t.Errorf("ClassicalBits(%s,%d)=%d want %d", c.alg, c.size, got, c.want)
		}
	}
	if AESBySize(128) != "AES-128" || AESBySize(7) != "AES" {
		t.Error("AESBySize")
	}
	if Lookup("nope").Status != model.Unknown {
		t.Error("Lookup fallback")
	}
}
