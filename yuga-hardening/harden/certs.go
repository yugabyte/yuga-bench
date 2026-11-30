package harden

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// CertFiles lists the files YugabyteDB expects in a certs dir for a node
// whose RPC address is host: ca.crt, node.<host>.crt, node.<host>.key.
func CertFiles(dir, host string) (ca, crt, key string) {
	return filepath.Join(dir, "ca.crt"), filepath.Join(dir, "node."+host+".crt"), filepath.Join(dir, "node."+host+".key")
}

// HaveCerts reports whether dir already holds certificates for host.
func HaveCerts(dir, host string) bool {
	ca, crt, key := CertFiles(dir, host)
	for _, f := range []string{ca, crt, key} {
		if _, err := os.Stat(f); err != nil {
			return false
		}
	}
	return true
}

// GenerateCerts creates a private CA (reused if ca.key exists) and a node
// certificate for host and the extra names/IPs. It is meant for clusters
// without an organisational CA; production clusters should pass --certs-dir
// with certificates from their own CA.
func GenerateCerts(dir, host string, names []string, validity time.Duration) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	caPath, crtPath, keyPath := CertFiles(dir, host)
	caKeyPath := filepath.Join(dir, "ca.key")

	caCert, caKey, err := loadCA(caPath, caKeyPath)
	if err != nil {
		caKey, err = rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return err
		}
		tmpl := &x509.Certificate{
			SerialNumber:          serial(),
			Subject:               pkix.Name{CommonName: "yuga-hardening CA", Organization: []string{"YugabyteDB"}},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(validity * 2),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
		if err != nil {
			return err
		}
		if caCert, err = x509.ParseCertificate(der); err != nil {
			return err
		}
		if err := writePEM(caPath, "CERTIFICATE", der, 0o644); err != nil {
			return err
		}
		kb, err := x509.MarshalPKCS8PrivateKey(caKey)
		if err != nil {
			return err
		}
		if err := writePEM(caKeyPath, "PRIVATE KEY", kb, 0o600); err != nil {
			return err
		}
	}

	nodeKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: host, Organization: []string{"YugabyteDB"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	seen := map[string]bool{}
	for _, n := range append([]string{host}, names...) {
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &nodeKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	if err := writePEM(crtPath, "CERTIFICATE", der, 0o644); err != nil {
		return err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(nodeKey)
	if err != nil {
		return err
	}
	return writePEM(keyPath, "PRIVATE KEY", kb, 0o600)
}

func loadCA(certPath, keyPath string) (*x509.Certificate, *rsa.PrivateKey, error) {
	cb, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, err
	}
	kb, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}
	cp, _ := pem.Decode(cb)
	kp, _ := pem.Decode(kb)
	if cp == nil || kp == nil {
		return nil, nil, fmt.Errorf("bad PEM in %s or %s", certPath, keyPath)
	}
	cert, err := x509.ParseCertificate(cp.Bytes)
	if err != nil {
		return nil, nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(kp.Bytes)
	if err != nil {
		return nil, nil, err
	}
	ek, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("%s is not an RSA key", keyPath)
	}
	return cert, ek, nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	return n
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	data := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	return os.WriteFile(path, data, mode)
}
