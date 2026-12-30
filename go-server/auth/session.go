package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const CookieName = "trivy-ui-session"

type Session struct {
	Principal Principal
	Expiry    time.Time
}

type CookieSessionManager struct {
	secret   []byte
	duration time.Duration
	secure   bool
	sameSite http.SameSite
	purpose  string
}

type sessionPayload struct {
	Subject  string   `json:"sub"`
	Username string   `json:"name,omitempty"`
	Groups   []string `json:"groups,omitempty"`
	Expiry   int64    `json:"exp"`
}

func NewCookieSessionManager(secret []byte, duration time.Duration, secure bool, sameSite string) (*CookieSessionManager, error) {
	if len(secret) < 32 {
		return nil, fmt.Errorf("session secret must be at least 32 bytes")
	}
	if duration <= 0 {
		return nil, fmt.Errorf("session duration must be positive")
	}
	policy, err := parseSameSite(sameSite)
	if err != nil {
		return nil, err
	}
	if policy == http.SameSiteNoneMode && !secure {
		return nil, fmt.Errorf("SameSite=None requires secure cookies")
	}
	return &CookieSessionManager{secret: append([]byte(nil), secret...), duration: duration, secure: secure, sameSite: policy}, nil
}

func (m *CookieSessionManager) Create(w http.ResponseWriter, principal Principal) error {
	expiry := time.Now().Add(m.duration).UTC()
	payload := sessionPayload{Subject: principal.Subject, Username: principal.Username, Groups: principal.Groups, Expiry: expiry.Unix()}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    m.seal(m.purpose, raw),
		Path:     "/",
		Expires:  expiry,
		MaxAge:   int(m.duration.Seconds()),
		HttpOnly: true,
		Secure:   m.secure,
		SameSite: m.sameSite,
	})
	return nil
}

func (m *CookieSessionManager) Read(r *http.Request) (Session, error) {
	cookie, err := r.Cookie(CookieName)
	if err != nil {
		return Session{}, err
	}
	raw, err := m.open(m.purpose, cookie.Value)
	if err != nil {
		return Session{}, err
	}
	var payload sessionPayload
	if err := json.Unmarshal(raw, &payload); err != nil || payload.Subject == "" {
		return Session{}, fmt.Errorf("invalid session payload")
	}
	expiry := time.Unix(payload.Expiry, 0)
	if !expiry.After(time.Now()) {
		return Session{}, fmt.Errorf("session expired")
	}
	return Session{Principal: Principal{Subject: payload.Subject, Username: payload.Username, Groups: payload.Groups}, Expiry: expiry}, nil
}

func (m *CookieSessionManager) Clear(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true, Secure: m.secure, SameSite: m.sameSite})
}

func parseSameSite(value string) (http.SameSite, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "lax":
		return http.SameSiteLaxMode, nil
	case "strict":
		return http.SameSiteStrictMode, nil
	case "none":
		return http.SameSiteNoneMode, nil
	default:
		return 0, fmt.Errorf("unsupported cookie SameSite policy %q (supported: lax, strict, none)", value)
	}
}

func (m *CookieSessionManager) seal(purpose string, raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(m.mac(purpose, raw))
}

func (m *CookieSessionManager) open(purpose, value string) ([]byte, error) {
	encoded, signature, ok := strings.Cut(value, ".")
	if !ok {
		return nil, fmt.Errorf("invalid session")
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	providedMAC, macErr := base64.RawURLEncoding.DecodeString(signature)
	if err != nil || macErr != nil || !hmac.Equal(providedMAC, m.mac(purpose, raw)) {
		return nil, fmt.Errorf("invalid session signature")
	}
	return raw, nil
}

// mac binds the purpose, so that one kind of cookie is never accepted as another.
func (m *CookieSessionManager) mac(purpose string, raw []byte) []byte {
	h := hmac.New(sha256.New, m.secret)
	_, _ = h.Write([]byte(purpose))
	_, _ = h.Write(raw)
	return h.Sum(nil)
}

func ParseDuration(value string, fallback time.Duration) (time.Duration, error) {
	if value == "" {
		return fallback, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", value, err)
	}
	return duration, nil
}

func ExpiryString(expiry time.Time) string {
	return strconv.FormatInt(expiry.Unix(), 10)
}
