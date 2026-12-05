package authz

import (
	"errors"
	"net/http"
	"strings"
	"time"
)

// serveRefreshGrant rotates a refresh token. Every check the code grant
// applies to the client still applies here: the client must not be
// revoked and its grant must still be ACTIVE, so an operator's revocation
// terminates the refresh lineage without hunting individual tokens.
func (s *Server) serveRefreshGrant(w http.ResponseWriter, r *http.Request) {
	clientID, clientSecret, credErr := extractClientCredentials(r)
	if credErr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": credErr.Error()})
		return
	}
	refreshStr, okRef := singlePostParam(r, "refresh_token")
	if !okRef {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": "duplicate refresh_token parameter"})
		return
	}
	resourceValues := r.PostForm["resource"]
	if clientID == "" || refreshStr == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	// Any supplied resource must be exact and unambiguous, regardless of client mode.
	if len(resourceValues) > 0 && !hasExactResource(resourceValues, s.RouteURL) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_target",
			"error_description": "resource must be this route's canonical URL"})
		return
	}
	client, cerr := s.scopedClient(clientID)
	if cerr != nil || client.RevokedAt != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client",
			"error_description": "client revoked"})
		return
	}
	if client.ClientMode == "confidential" {
		if !authenticateConfidentialClient(client, clientSecret) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client",
				"error_description": "client authentication failed"})
			return
		}
		// Confidential clients may omit resource on refresh (derived from the
		// bound grant), while any supplied foreign or ambiguous resource is rejected.
		if len(resourceValues) > 0 && !hasExactResource(resourceValues, s.RouteURL) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_target",
				"error_description": "resource must be this route's canonical URL"})
			return
		}
		grant, err := s.Store.GetGrant(clientID, s.tenant(), s.RouteID)
		if err != nil || validateGrantPolicyLive(s.Store, grant, s.tenant(), s.RouteID) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
				"error_description": "client is not approved for this route"})
			return
		}
		oldHash := HashSecret(refreshStr)
		if client.RefreshPolicy == "google_confidential" {
			// Prepare and sign access token BEFORE extending stored expiration
			// (OCL-R6-008) so signing/RNG failure never mutates refresh state.
			existing, gerr := s.Store.GetOpaqueRefresh(oldHash, clientID, s.tenant(), s.RouteID)
			if gerr != nil || existing.RevokedAt != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
					"error_description": "refresh token invalid, expired, or revoked"})
				return
			}
			preparedScope := strings.TrimSpace(existing.Scope)
			if preparedScope == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
					"error_description": "refresh token has no stored scope; reauthorization required"})
				return
			}
			pubPol, polErr := s.effectivePublicationPolicy()
			if polErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error",
					"error_description": "publication authority policy unavailable"})
				return
			}
			if err := ValidateScopeAuthority(preparedScope, grant, pubPol); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
					"error_description": "refresh token scope is no longer authorized"})
				return
			}
			accessJTI, err := MintJTI()
			if err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			access, err := s.Issuer.Mint(TokenClaims{
				Issuer:   s.IssuerURL,
				Subject:  clientID,
				Audience: s.RouteURL,
				Tenant:   s.tenant(),
				Route:    s.RouteID,
				Scope:    preparedScope,
				Expiry:   time.Now().Add(s.tokenTTL()).Unix(),
				ID:       accessJTI,
			})
			if err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			rec, err := s.Store.ExtendOpaqueRefresh(
				oldHash, clientID, s.tenant(), s.RouteID, preparedScope, time.Now().UTC(), s.refreshTTL(),
			)
			if err != nil {
				if errors.Is(err, ErrInvalidGrant) || errors.Is(err, ErrRefreshReplay) {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
						"error_description": "refresh token invalid, expired, or revoked"})
					return
				}
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error",
					"error_description": "refresh extension persistence failure"})
				return
			}
			grantedScope := strings.TrimSpace(rec.Scope)
			if grantedScope == "" || grantedScope != preparedScope {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error",
					"error_description": "refresh credential preparation invariant mismatch"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"access_token":  access,
				"token_type":    "Bearer",
				"expires_in":    int(s.tokenTTL().Seconds()),
				"refresh_token": refreshStr,
				"scope":         grantedScope,
			})
			return
		}
		// Prepare replacement credentials BEFORE atomically committing rotation
		// (OCL-REL-001) so a signing or RNG error never burns a live refresh token.
		existing, gerr := s.Store.GetOpaqueRefresh(oldHash, clientID, s.tenant(), s.RouteID)
		if gerr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
				"error_description": "refresh token invalid, rotated, expired, or revoked"})
			return
		}
		// If already revoked, let RotateOpaqueRefresh run its atomic replay-revocation path.
		var preparedAccess string
		var preparedScope string
		if existing.RevokedAt == nil {
			preparedScope = strings.TrimSpace(existing.Scope)
			if preparedScope == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
					"error_description": "refresh token has no stored scope; reauthorization required"})
				return
			}
			pubPol, polErr := s.effectivePublicationPolicy()
			if polErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error",
					"error_description": "publication authority policy unavailable"})
				return
			}
			if err := ValidateScopeAuthority(preparedScope, grant, pubPol); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
					"error_description": "refresh token scope is no longer authorized"})
				return
			}
			accessJTI, err := MintJTI()
			if err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			preparedAccess, err = s.Issuer.Mint(TokenClaims{
				Issuer:   s.IssuerURL,
				Subject:  clientID,
				Audience: s.RouteURL,
				Tenant:   s.tenant(),
				Route:    s.RouteID,
				Scope:    preparedScope,
				Expiry:   time.Now().Add(s.tokenTTL()).Unix(),
				ID:       accessJTI,
			})
			if err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
		}
		newRtok, rerr := mintOpaqueRefreshToken()
		if rerr != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		rec, err := s.Store.RotateOpaqueRefresh(
			oldHash, HashSecret(newRtok), clientID, s.tenant(), s.RouteID, preparedScope, time.Now().UTC(), s.refreshTTL(),
		)
		if err != nil {
			if errors.Is(err, ErrRefreshReplay) || errors.Is(err, ErrInvalidGrant) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
					"error_description": "refresh token invalid, rotated, expired, or revoked"})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error",
				"error_description": "refresh rotation persistence failure"})
			return
		}
		grantedScope := strings.TrimSpace(rec.Scope)
		if grantedScope == "" || preparedAccess == "" || grantedScope != preparedScope {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error",
				"error_description": "refresh credential preparation invariant mismatch"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token":  preparedAccess,
			"token_type":    "Bearer",
			"expires_in":    int(s.tokenTTL().Seconds()),
			"refresh_token": newRtok,
			"scope":         grantedScope,
		})
		return
	}
	if !hasExactResource(resourceValues, s.RouteURL) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_target",
			"error_description": "resource must be this route's canonical URL"})
		return
	}
	// OCL-PAIR-009: Newly issued public-client refresh tokens are durable,
	// family-bound opaque credentials (rtok_...) rotated atomically with
	// family-level replay revocation. Legacy pre-V26 JWT refresh tokens remain
	// accepted during rolling upgrade via the path below.
	if strings.HasPrefix(refreshStr, "rtok_") {
		grant, err := s.Store.GetGrant(clientID, s.tenant(), s.RouteID)
		if err != nil || validateGrantPolicyLive(s.Store, grant, s.tenant(), s.RouteID) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
				"error_description": "client is not approved for this route"})
			return
		}
		oldHash := HashSecret(refreshStr)
		existing, gerr := s.Store.GetOpaqueRefresh(oldHash, clientID, s.tenant(), s.RouteID)
		if gerr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
				"error_description": "refresh token invalid, rotated, expired, or revoked"})
			return
		}
		var preparedAccess string
		var preparedScope string
		if existing.RevokedAt == nil {
			preparedScope = strings.TrimSpace(existing.Scope)
			if preparedScope == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
					"error_description": "refresh token has no stored scope; reauthorization required"})
				return
			}
			pubPol, polErr := s.effectivePublicationPolicy()
			if polErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error",
					"error_description": "publication authority policy unavailable"})
				return
			}
			if err := ValidateScopeAuthority(preparedScope, grant, pubPol); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
					"error_description": "refresh token scope is no longer authorized"})
				return
			}
			accessJTI, err := MintJTI()
			if err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
			preparedAccess, err = s.Issuer.Mint(TokenClaims{
				Issuer:   s.IssuerURL,
				Subject:  clientID,
				Audience: s.RouteURL,
				Tenant:   s.tenant(),
				Route:    s.RouteID,
				Scope:    preparedScope,
				Expiry:   time.Now().Add(s.tokenTTL()).Unix(),
				ID:       accessJTI,
			})
			if err != nil {
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
		}
		newRtok, rerr := mintOpaqueRefreshToken()
		if rerr != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		rec, err := s.Store.RotateOpaqueRefresh(
			oldHash, HashSecret(newRtok), clientID, s.tenant(), s.RouteID, preparedScope, time.Now().UTC(), s.refreshTTL(),
		)
		if err != nil {
			if errors.Is(err, ErrRefreshReplay) || errors.Is(err, ErrInvalidGrant) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
					"error_description": "refresh token invalid, rotated, expired, or revoked"})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error",
				"error_description": "refresh rotation persistence failure"})
			return
		}
		grantedScope := strings.TrimSpace(rec.Scope)
		if grantedScope == "" || preparedAccess == "" || grantedScope != preparedScope {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error",
				"error_description": "refresh credential preparation invariant mismatch"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token":  preparedAccess,
			"token_type":    "Bearer",
			"expires_in":    int(s.tokenTTL().Seconds()),
			"refresh_token": newRtok,
			"scope":         grantedScope,
		})
		return
	}
	claims, err := s.Issuer.Verify(refreshStr)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
			"error_description": "refresh token verification failed"})
		return
	}
	// A refresh credential is only ever accepted here: an access token
	// presented to this grant (or a refresh token at the tool path) is a
	// credential-kind confusion and is refused.
	if claims.TokenType != "refresh" || claims.ID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
			"error_description": "not a refresh token"})
		return
	}
	if claims.Subject != clientID || !claims.ValidateAudience(s.RouteURL) ||
		!claims.ValidateIssuer(s.IssuerURL) || claims.Tenant != s.tenant() || claims.Route != s.RouteID {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
			"error_description": "refresh token is not bound to this client and route"})
		return
	}
	// Validate scope BEFORE burning the refresh token (OCL-SEC-006). Never
	// synthesize broader authority from an absent scope.
	grantedScope := strings.TrimSpace(claims.Scope)
	if grantedScope == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
			"error_description": "refresh token has no stored scope; reauthorization required"})
		return
	}
	// Rotation with replay detection: the presented token must be
	// unrevoked. A rotated-out (replayed) token lands here and fails
	// closed — RFC 6749 §6 behavior.
	if revoked, rerr := s.Store.IsTokenRevoked(claims.ID, s.tenant(), s.RouteID); rerr != nil || revoked {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
			"error_description": "refresh token already rotated or revoked"})
		return
	}
	if client, cerr := s.scopedClient(clientID); cerr != nil || client.RevokedAt != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client",
			"error_description": "client revoked"})
		return
	}
	grant, err := s.Store.GetGrant(clientID, s.tenant(), s.RouteID)
	if err != nil || validateGrantPolicyLive(s.Store, grant, s.tenant(), s.RouteID) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
			"error_description": "client is not approved for this route"})
		return
	}
	pubPol, polErr := s.effectivePublicationPolicy()
	if polErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error",
			"error_description": "publication authority policy unavailable"})
		return
	}
	if err := ValidateScopeAuthority(grantedScope, grant, pubPol); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
			"error_description": "refresh token scope is no longer authorized"})
		return
	}
	// Prepare replacement credentials BEFORE atomically burning the old refresh
	// token (OCL-REL-001), so any RNG or signing failure leaves the client's
	// current refresh token intact.
	accessJTI, err := MintJTI()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	access, err := s.Issuer.Mint(TokenClaims{
		Issuer:   s.IssuerURL,
		Subject:  clientID,
		Audience: s.RouteURL,
		Tenant:   s.tenant(),
		Route:    s.RouteID,
		Scope:    grantedScope,
		Expiry:   time.Now().Add(s.tokenTTL()).Unix(),
		ID:       accessJTI,
	})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var refresh string
	if hasScope(grantedScope, "offline_access") {
		refreshJTI, err := MintJTI()
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		refresh, err = s.Issuer.Mint(TokenClaims{
			Issuer:    s.IssuerURL,
			Subject:   clientID,
			Audience:  s.RouteURL,
			Tenant:    s.tenant(),
			Route:     s.RouteID,
			Scope:     grantedScope,
			Expiry:    time.Now().Add(s.refreshTTL()).Unix(),
			ID:        refreshJTI,
			TokenType: "refresh",
		})
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	}
	// Atomically revalidate live authority and scope AND burn the old public
	// refresh token inside ONE transaction (OCL-R9-011, OCL-R14-001).
	burned, berr := s.Store.BurnRefreshTokenAuthorized(claims.ID, clientID, s.tenant(), s.RouteID, grantedScope)
	if berr != nil {
		if errors.Is(berr, ErrInvalidGrant) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
				"error_description": "client is not approved for this route"})
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !burned {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant",
			"error_description": "refresh token already rotated or revoked"})
		return
	}
	resp := map[string]any{
		"access_token": access,
		"token_type":   "Bearer",
		"expires_in":   int(s.tokenTTL().Seconds()),
		"scope":        grantedScope,
	}
	if refresh != "" {
		resp["refresh_token"] = refresh
	}
	writeJSON(w, http.StatusOK, resp)
}

// refreshTTL bounds a refresh token. Zero selects DefaultRefreshTTL.
func (s *Server) refreshTTL() time.Duration {
	if s.RefreshTTL > 0 {
		return s.RefreshTTL
	}
	return DefaultRefreshTTL
}
