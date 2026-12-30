package api

import (
	"errors"
	"net/http"

	"trivy-ui/auth"
	"trivy-ui/utils"
)

// Values of the auth_error query parameter that the sign-in page explains.
const (
	authErrorRejected    = "rejected"
	authErrorNoAccess    = "no_access"
	authErrorUnavailable = "unavailable"
)

func (h *Handler) oidcClient(w http.ResponseWriter, r *http.Request) *auth.OIDCClient {
	if h.auth == nil || h.auth.OIDC() == nil {
		http.NotFound(w, r)
		return nil
	}
	return h.auth.OIDC()
}

func (h *Handler) OIDCLogin(w http.ResponseWriter, r *http.Request) {
	client := h.oidcClient(w, r)
	if client == nil {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	target, err := client.Begin(w, r.URL.Query().Get("returnTo"))
	if err != nil {
		h.redirectAuthError(w, r, err)
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (h *Handler) OIDCCallback(w http.ResponseWriter, r *http.Request) {
	client := h.oidcClient(w, r)
	if client == nil {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	principal, returnTo, err := client.Complete(w, r)
	if err != nil {
		h.redirectAuthError(w, r, err)
		return
	}
	auditFromRequest(r).username = principal.Username
	scope, err := h.auth.ScopesFor(principal)
	if err != nil {
		h.redirectAuthError(w, r, err)
		return
	}
	if !scope.AllowsAnything() {
		utils.LogWarning("auth_login_without_access", map[string]interface{}{
			"src_ip": getClientIP(r),
			"user":   principal.Username,
			"groups": principal.Groups,
		})
		http.Redirect(w, r, "/?auth_error="+authErrorNoAccess, http.StatusFound)
		return
	}
	if err := h.auth.CreateSession(w, principal); err != nil {
		h.redirectAuthError(w, r, err)
		return
	}
	utils.LogInfo("auth_login_succeeded", map[string]interface{}{
		"src_ip": getClientIP(r),
		"user":   principal.Username,
		"groups": principal.Groups,
	})
	http.Redirect(w, r, returnTo, http.StatusFound)
}

func (h *Handler) redirectAuthError(w http.ResponseWriter, r *http.Request, err error) {
	code := authErrorUnavailable
	if errors.Is(err, auth.ErrOIDCRejected) {
		code = authErrorRejected
	}
	utils.LogWarning("auth_oidc_failed", map[string]interface{}{
		"src_ip": getClientIP(r),
		"reason": code,
		"error":  err.Error(),
	})
	http.Redirect(w, r, "/?auth_error="+code, http.StatusFound)
}
