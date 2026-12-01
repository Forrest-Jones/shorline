package fixture

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
)

func all() {
	k, _ := rsa.GenerateKey(rand.Reader, 3072)
	_, _ = rsa.SignPKCS1v15(rand.Reader, k, 0, nil)
	e, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_ = e
	_, _ = ecdh.P384().GenerateKey(rand.Reader)
	_, _ = ecdh.X25519().GenerateKey(rand.Reader)
	_, _, _ = ed25519.GenerateKey(rand.Reader)
	_ = md5.Sum(nil)
	_ = sha1.Sum(nil)
	_ = &tls.Config{MinVersion: tls.VersionTLS10}
	_ = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	_, _ = mlkem.GenerateKey768()
}
