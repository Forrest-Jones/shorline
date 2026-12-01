package netscan

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/Forrest-Jones/shorline/internal/certscan"
	"github.com/Forrest-Jones/shorline/internal/kb"
	"github.com/Forrest-Jones/shorline/internal/model"
	"golang.org/x/crypto/ssh"
)

// SSHResult summarizes an SSH server's KEXINIT.
type SSHResult struct {
	Target   string   `json:"target"`
	Banner   string   `json:"banner"`
	Kex      []string `json:"kex"`
	HostKeys []string `json:"hostKeyAlgorithms"`
	Ciphers  []string `json:"ciphers"`
	MACs     []string `json:"macs"`
	PQCKex   []string `json:"pqcKex"`
	Error    string   `json:"error,omitempty"`
}

// ReadKexInit connects, exchanges banners and parses the server's SSH_MSG_KEXINIT (RFC 4253 §7.1).
func ReadKexInit(target string, timeout time.Duration) (SSHResult, error) {
	res := SSHResult{Target: target}
	c, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		return res, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	br := bufio.NewReader(c)
	for i := 0; i < 50; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			return res, fmt.Errorf("reading banner: %w", err)
		}
		if strings.HasPrefix(line, "SSH-") {
			res.Banner = strings.TrimSpace(line)
			break
		}
	}
	if res.Banner == "" {
		return res, errors.New("no SSH banner")
	}
	if _, err := c.Write([]byte("SSH-2.0-shorline\r\n")); err != nil {
		return res, err
	}
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return res, err
	}
	plen := binary.BigEndian.Uint32(hdr[:4])
	if plen < 2 || plen > 256*1024 {
		return res, fmt.Errorf("bad packet length %d", plen)
	}
	body := make([]byte, plen-1)
	if _, err := io.ReadFull(br, body); err != nil {
		return res, err
	}
	pad := int(hdr[4])
	if pad > len(body) {
		return res, errors.New("bad padding")
	}
	payload := body[:len(body)-pad]
	lists, err := ParseKexInit(payload)
	if err != nil {
		return res, err
	}
	res.Kex, res.HostKeys, res.Ciphers, res.MACs = lists[0], lists[1], lists[2], lists[4]
	for _, k := range res.Kex {
		if a := kb.SSHKexStatus(k); a == "mlkem768x25519" || a == "sntrup761x25519" {
			res.PQCKex = append(res.PQCKex, k)
		}
	}
	return res, nil
}

// ParseKexInit parses an SSH_MSG_KEXINIT payload into its 10 name-lists.
func ParseKexInit(p []byte) ([][]string, error) {
	if len(p) < 17 || p[0] != 20 {
		return nil, errors.New("not a KEXINIT message")
	}
	p = p[17:]
	var out [][]string
	for i := 0; i < 10; i++ {
		if len(p) < 4 {
			return nil, errors.New("truncated name-list")
		}
		n := binary.BigEndian.Uint32(p)
		p = p[4:]
		if int(n) > len(p) {
			return nil, errors.New("truncated name-list")
		}
		s := string(p[:n])
		p = p[n:]
		if s == "" {
			out = append(out, nil)
		} else {
			out = append(out, strings.Split(s, ","))
		}
	}
	return out, nil
}

var errGotKey = errors.New("shorline: host key captured")

// fetchHostKey completes key exchange (no authentication) to learn the actual host key size.
func fetchHostKey(target, alg string, timeout time.Duration) (ssh.PublicKey, error) {
	var got ssh.PublicKey
	cfg := &ssh.ClientConfig{User: "shorline-inventory", Timeout: timeout, HostKeyAlgorithms: []string{alg},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error { got = k; return errGotKey }}
	_, err := ssh.Dial("tcp", target, cfg)
	if got != nil {
		return got, nil
	}
	return nil, err
}

// ScanSSH probes one host:port.
func ScanSSH(target string, opt Options) (SSHResult, []model.Finding) {
	if opt.Timeout == 0 {
		opt.Timeout = 8 * time.Second
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "22")
	}
	res, err := ReadKexInit(target, opt.Timeout)
	if err != nil {
		res.Error = err.Error()
		return res, nil
	}
	loc := model.Location{Target: target}
	mk := func(rule, an, title string, d map[string]string) model.Finding {
		a := kb.Lookup(an)
		if d == nil {
			d = map[string]string{}
		}
		d["protocol"] = "ssh"
		d["banner"] = res.Banner
		f := model.Finding{RuleID: rule, Category: model.CatNetwork, Title: title, Algorithm: an, Primitive: a.Primitive, Confidence: "high",
			QuantumStatus: a.Status, Replacement: a.Replacement, Standards: a.Standards, Location: loc, Details: d, Snippet: title}
		f.ComputeFingerprint()
		return f
	}
	var out []model.Finding
	kexd := map[string]string{"kex": strings.Join(res.Kex, ",")}
	if len(res.PQCKex) > 0 {
		an := kb.SSHKexStatus(res.PQCKex[0])
		out = append(out, mk("NET-SSH-HYBRID-PQC", an, "SSH server offers post-quantum hybrid key exchange: "+strings.Join(res.PQCKex, ", "), kexd))
	} else {
		out = append(out, mk("NET-SSH-NO-PQC-KEX", "ECDH", "SSH server offers no post-quantum key exchange (upgrade to OpenSSH 10+ for mlkem768x25519-sha256)", kexd))
	}
	for _, k := range res.Kex {
		if strings.HasSuffix(k, "-sha1") || k == "diffie-hellman-group1-sha1" {
			out = append(out, mk("NET-SSH-WEAK-KEX", "SHA-1", "SSH server offers legacy SHA-1 key exchange: "+k, map[string]string{"kex": k}))
		}
	}
	for _, c := range res.Ciphers {
		l := strings.ToLower(c)
		switch {
		case strings.Contains(l, "3des"):
			out = append(out, mk("NET-SSH-WEAK-CIPHER", "3DES", "SSH server offers "+c, nil))
		case strings.Contains(l, "arcfour"):
			out = append(out, mk("NET-SSH-WEAK-CIPHER", "RC4", "SSH server offers "+c, nil))
		}
	}
	// Host keys: try to capture the actual key for each family offered.
	seenFam := map[string]bool{}
	for _, hk := range res.HostKeys {
		fam := kb.SSHHostKeyAlg(hk)
		if fam == "" || seenFam[fam] || strings.Contains(hk, "cert-v01") {
			continue
		}
		seenFam[fam] = true
		if k, err := fetchHostKey(target, hk, opt.Timeout); err == nil && k != nil {
			f := certscan.SSHKeyFinding("", 0, k, "SSH host key")
			f.Location, f.Category, f.RuleID = loc, model.CatNetwork, "NET-SSH-HOSTKEY-"+strings.ToUpper(strings.ReplaceAll(fam, "-", ""))
			f.Details["protocol"], f.Details["hostKeyAlgorithm"] = "ssh", hk
			f.ComputeFingerprint()
			out = append(out, f)
		} else {
			out = append(out, mk("NET-SSH-HOSTKEY-"+strings.ToUpper(strings.ReplaceAll(fam, "-", "")), fam, "SSH host key algorithm offered: "+hk, map[string]string{"hostKeyAlgorithm": hk}))
		}
	}
	return res, out
}
