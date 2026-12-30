package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"trivy-ui/utils"

	"gopkg.in/yaml.v3"
)

const tokenPrefix = "trivyui_"

// TokenStore holds the names of the access tokens and the SHA-256 of each. A plain digest is enough, because tokens
// are random and long, unlike passwords.
type TokenStore struct {
	digests map[string][]byte
}

func LoadTokenStore(path string) (*TokenStore, error) {
	data, err := utils.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read access tokens %q: %w", path, err)
	}
	var config struct {
		Tokens map[string]string `yaml:"tokens"`
	}
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("parse access tokens %q: %w", path, err)
	}
	if len(config.Tokens) == 0 {
		return nil, fmt.Errorf("access tokens %q must define at least one token", path)
	}
	store := &TokenStore{digests: make(map[string][]byte, len(config.Tokens))}
	for name, value := range config.Tokens {
		if name == "" || strings.TrimSpace(name) != name {
			return nil, fmt.Errorf("access token name %q is empty or has surrounding spaces", name)
		}
		digest, err := hex.DecodeString(value)
		if err != nil || len(digest) != sha256.Size {
			return nil, fmt.Errorf("access token %q must be the hash that generate-token prints, not the token", name)
		}
		store.digests[name] = digest
	}
	return store, nil
}

func (s *TokenStore) Authenticate(token string) (Principal, bool) {
	if !strings.HasPrefix(token, tokenPrefix) {
		return Principal{}, false
	}
	digest := sha256.Sum256([]byte(token))
	found := ""
	for name, known := range s.digests {
		if subtle.ConstantTimeCompare(digest[:], known) == 1 {
			found = name
		}
	}
	if found == "" {
		return Principal{}, false
	}
	subject := tokenSubjectPrefix + found
	return Principal{Subject: subject, Username: subject, isToken: true}, true
}

// GenerateToken returns a new token and the hash to configure.
func GenerateToken() (token, hash string) {
	var secret [32]byte
	_, _ = rand.Read(secret[:]) // never fails
	token = tokenPrefix + base64.RawURLEncoding.EncodeToString(secret[:])
	digest := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(digest[:])
}
