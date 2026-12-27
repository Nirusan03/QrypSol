// INTENTIONALLY VULNERABLE. Test data for QrypSol.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	legacy "crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net/http"
)

// md5.Sum in a comment is not a finding, and neither is the text below.
const help = "Files are named with md5.Sum(data) and signed with rsa.SignPSS(key)."

func newKeys() (*rsa.PrivateKey, *ecdsa.PrivateKey, error) {
	transport, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		return nil, nil, err
	}
	curve := elliptic.P256()
	signer, err := ecdsa.GenerateKey(curve, rand.Reader)
	return transport, signer, err
}

func fileName(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

func etag(body []byte) []byte {
	h := legacy.New()
	h.Write(body)
	return h.Sum(nil)
}

func webhookSignature(key, body []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	return mac.Sum(nil)
}

func client() *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS10,
			MaxVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		},
	}}
}

// Already migrated: reported in the CBOM as quantum-safe.
func sessionKey() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}
