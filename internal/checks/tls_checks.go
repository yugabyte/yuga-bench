package checks

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/yugabyte/yuga-bench/internal/collect"
)

// oldProtocols reports an ssl_protocols flag that allows anything older
// than TLS 1.2. An empty flag means the server default (TLS 1.2 and later).
func oldProtocols(s *collect.Server) string {
	v, _, _ := s.Flag("ssl_protocols")
	var old []string
	for _, p := range strings.FieldsFunc(strings.ToLower(v), func(r rune) bool { return r == ',' || r == ' ' }) {
		switch p {
		case "ssl2", "ssl3", "tls10", "tls11":
			old = append(old, p)
		}
	}
	if len(old) == 0 {
		return ""
	}
	return fmt.Sprintf("--ssl_protocols=%s allows %s; require tls12 or later", v, strings.Join(old, ", "))
}

// weakCipherTokens returns the enabled OpenSSL cipher-string tokens that
// admit weak suites. Tokens removed with ! or - are not enabled.
func weakCipherTokens(list string) []string {
	var out []string
	for _, t := range strings.FieldsFunc(list, func(r rune) bool { return r == ':' || r == ',' || r == ' ' }) {
		if strings.HasPrefix(t, "!") || strings.HasPrefix(t, "-") {
			continue
		}
		switch u := strings.ToUpper(strings.TrimPrefix(t, "+")); u {
		case "MEDIUM", "LOW", "3DES", "RC4", "DES", "EXPORT", "NULL", "ENULL", "MD5":
			out = append(out, u)
		}
	}
	return out
}

// certFindings inspects the certificates and private keys in the given
// certificate directories. Problems fail the control: an expired
// certificate, or a private key that group or others can read. Warnings
// are a certificate close to expiry (policy key tls_cert_expiry_warn_days)
// and a directory that could not be read.
func certFindings(env *Env, dirs []string) (ev, problems, warns []string) {
	warnDays, err := strconv.Atoi(env.Policy.String("tls_cert_expiry_warn_days"))
	if err != nil || warnDays < 0 {
		warnDays = 30
	}
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		entries, err := os.ReadDir(env.Node.Host.Path(dir))
		if err != nil {
			warns = append(warns, fmt.Sprintf("certificate directory %s could not be read, so expiry and key permissions are unchecked (%v)", dir, err))
			continue
		}
		certs := 0
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			p := filepath.Join(dir, e.Name())
			switch strings.ToLower(filepath.Ext(e.Name())) {
			case ".key":
				info, err := e.Info()
				if err != nil {
					continue
				}
				mode := info.Mode().Perm()
				if mode&0o077 != 0 {
					problems = append(problems, fmt.Sprintf("private key %s is mode %04o; group and others must have no access (chmod 0400)", p, mode))
				} else {
					ev = append(ev, fmt.Sprintf("%s: mode %04o", p, mode))
				}
			case ".crt", ".pem":
				data, err := env.Node.Host.ReadFile(p)
				if err != nil {
					warns = append(warns, fmt.Sprintf("%s could not be read (%v)", p, err))
					continue
				}
				for {
					var block *pem.Block
					block, data = pem.Decode(data)
					if block == nil {
						break
					}
					if block.Type != "CERTIFICATE" {
						continue
					}
					c, err := x509.ParseCertificate(block.Bytes)
					if err != nil {
						continue
					}
					certs++
					days := int(c.NotAfter.Sub(env.Now).Hours() / 24)
					when := c.NotAfter.UTC().Format("2006-01-02")
					switch {
					case !env.Now.Before(c.NotAfter):
						problems = append(problems, fmt.Sprintf("certificate %s (%s) expired on %s", p, c.Subject.CommonName, when))
					case days < warnDays:
						warns = append(warns, fmt.Sprintf("certificate %s (%s) expires on %s, in %d day(s)", p, c.Subject.CommonName, when, days))
					default:
						ev = append(ev, fmt.Sprintf("%s: CN=%s, expires %s (%d days)", p, c.Subject.CommonName, when, days))
					}
				}
			}
		}
		if certs == 0 {
			warns = append(warns, fmt.Sprintf("no certificate found in %s", dir))
		}
	}
	return ev, problems, warns
}
