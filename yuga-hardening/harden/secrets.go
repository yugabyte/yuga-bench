package harden

import (
	"bufio"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"sort"
	"strings"
)

const passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

// NewPassword returns a random password of n characters from an alphabet that
// needs no quoting in SQL, CQL or shell.
func NewPassword(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	out := make([]byte, n)
	for i := range b {
		out[i] = passwordAlphabet[int(b[i])%len(passwordAlphabet)]
	}
	return string(out), nil
}

// ScramSHA256 returns the PostgreSQL SCRAM-SHA-256 verifier for password, so
// ALTER ROLE ... PASSWORD never carries the plaintext (it would otherwise
// show up in statement and audit logs).
func ScramSHA256(password string, salt []byte, iterations int) (string, error) {
	if salt == nil {
		salt = make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return "", err
		}
	}
	salted, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	if err != nil {
		return "", err
	}
	mac := func(key []byte, msg string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	clientKey := mac(salted, "Client Key")
	stored := sha256.Sum256(clientKey)
	serverKey := mac(salted, "Server Key")
	enc := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iterations, enc(salt), enc(stored[:]), enc(serverKey)), nil
}

// Credentials are the accounts yuga-hardening manages. They are stored in an
// env-style file (mode 0600) so operators and CI can source them.
type Credentials map[string]string

// Credential keys.
const (
	KeyYSQLUser     = "YSQL_USER"
	KeyYSQLPassword = "YSQL_PASSWORD"
	KeyYCQLUser     = "YCQL_USER"
	KeyYCQLPassword = "YCQL_PASSWORD"
)

// LoadCredentials reads a credentials file; a missing file is not an error.
func LoadCredentials(path string) (Credentials, error) {
	c := Credentials{}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			c[k] = strings.Trim(v, `'"`)
		}
	}
	return c, sc.Err()
}

// Save writes the credentials file with mode 0600.
func (c Credentials) Save(path string) error {
	keys := make([]string, 0, len(c))
	for k := range c {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("# Credentials set by yuga-hardening. Keep this file secret; move the\n")
	b.WriteString("# values to your secrets manager and delete it once stored there.\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%s\n", k, c[k])
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
