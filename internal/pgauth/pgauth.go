// Package pgauth implements PostgreSQL password verifiers (md5 and
// SCRAM-SHA-256) as stored in pg_authid.rolpassword, so a stored hash can be
// checked against a known password (such as a well-known default) offline.
package pgauth

import (
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // PostgreSQL's md5 password format
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// MD5 returns PostgreSQL's md5 verifier: "md5" + md5(password || user).
func MD5(user, password string) string {
	sum := md5.Sum([]byte(password + user)) //nolint:gosec
	return "md5" + hex.EncodeToString(sum[:])
}

// ScramSHA256 returns a SCRAM-SHA-256 verifier for password. A nil salt
// generates a random 16-byte salt.
func ScramSHA256(password string, salt []byte, iterations int) (string, error) {
	if salt == nil {
		salt = make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return "", err
		}
	}
	stored, server, err := scramKeys(password, salt, iterations)
	if err != nil {
		return "", err
	}
	enc := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iterations, enc(salt), enc(stored), enc(server)), nil
}

func scramKeys(password string, salt []byte, iterations int) (stored, server []byte, err error) {
	salted, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	if err != nil {
		return nil, nil, err
	}
	mac := func(msg string) []byte {
		h := hmac.New(sha256.New, salted)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	s := sha256.Sum256(mac("Client Key"))
	return s[:], mac("Server Key"), nil
}

// Matches reports whether verifier (a pg_authid.rolpassword value) is the
// hash of password for user. Unknown formats never match.
func Matches(verifier, user, password string) bool {
	switch {
	case strings.HasPrefix(verifier, "md5"):
		return subtle.ConstantTimeCompare([]byte(verifier), []byte(MD5(user, password))) == 1
	case strings.HasPrefix(verifier, "SCRAM-SHA-256$"):
		// SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>
		rest := strings.TrimPrefix(verifier, "SCRAM-SHA-256$")
		params, keys, ok := strings.Cut(rest, "$")
		if !ok {
			return false
		}
		iterStr, saltB64, ok := strings.Cut(params, ":")
		if !ok {
			return false
		}
		storedB64, serverB64, ok := strings.Cut(keys, ":")
		if !ok {
			return false
		}
		iter, err := strconv.Atoi(iterStr)
		if err != nil || iter <= 0 || iter > 10_000_000 {
			return false
		}
		salt, err1 := base64.StdEncoding.DecodeString(saltB64)
		wantStored, err2 := base64.StdEncoding.DecodeString(storedB64)
		wantServer, err3 := base64.StdEncoding.DecodeString(serverB64)
		if err1 != nil || err2 != nil || err3 != nil {
			return false
		}
		stored, server, err := scramKeys(password, salt, iter)
		if err != nil {
			return false
		}
		return subtle.ConstantTimeCompare(stored, wantStored) == 1 && subtle.ConstantTimeCompare(server, wantServer) == 1
	}
	return false
}
