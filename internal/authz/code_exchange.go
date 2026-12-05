package authz

import (
	"errors"
	"net/http"
	"strings"
	"time"
)

// serveCodeGrant exchanges an authorization code for tokens.
func (s *Server) serveCodeGrant(w http.ResponseWriter, r *http.Request) {
	codeStr, okCode := singlePostParam(r, "code")
	redirectURI, okRedir := singlePostParam(r, "redirect_uri")
	verifier, okVer := singlePostParam(r, "code_verifier")
	if !okCode || !okRedir || !okVer {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": "duplicate OAuth parameter"})
		return
	}
	clientID, clientSecret, credErr := extractClientCredentials(r)
	if credErr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request", "error_description": credErr.Error()})
		return
	}
	resourceValues := r.PostForm["resource"]

	// Any supplied resource must be exact and unambiguous. Public clients always
	// require resource; google_confidential clients may omit it on code exchange
	// (derived from the already route-bound authorization code).
	if len(resourceValues) > 0 && !hasExactResource(resourceValues, s.RouteURL) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_target",
			"error_description": "resource must be this route's canonical URL"})
		return
	}
	// Client-level revocation is rechecked here so a revoked client cannot
	// redeem an already-issued authorization code. The registration must
	// also belong to this route: a client_id minted through another
	// authorization server is not an identity here.
	client, cerr := s.scopedClient(clientID)
	if cerr != nil || client.RevokedAt != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client",
			"error_description": "client revoked"})
		return
	}
	if client.ClientMode == "confidential" && !authenticateConfidentialClient(client, clientSecret) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client",
			"error_description": "client authentication failed"})
		return
	}
	if !(client.ClientMode == "confidential" && client.RefreshPolicy == "google_confidential") && !hasExactResource(resourceValues, s.RouteURL) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_target",
			"error_description": "resource must be this route's canonical URL"})
		return
	}

	// Transactional ordering (OCL-R3-006): validate the authorization code,
	// redirect_uri, PKCE S256, live grant policy, scope, and prepare replacement
	// credentials BEFORE atomically consuming the code so invalid attempts or
	// local signing failures cannot burn a legitimate authorization code.
	code, err := s.Store.PeekCode(codeStr, clientID, s.tenant(), s.RouteID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": err.Error()})
		return
	}
	if code.RedirectURI != redirectURI {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	if err := VerifyPKCE(code.ChallengeMethod, code.Challenge, verifier); err != nil {
		// Fail-closed anti-brute-force invariant (RFC 7636): a failed PKCE
		// verification invalidates the code separately from issuance (OCL-R6-007).
		if ierr := s.Store.InvalidateCode(codeStr, clientID, s.tenant(), s.RouteID); ierr != nil {
			_ = s.Store.AuditAuthz("client", s.tenant(), s.RouteID, clientID, "pkce-invalidate", "error", ierr.Error())
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": err.Error()})
		return
	}
	grantedScope := strings.TrimSpace(code.Scope)
	if grantedScope == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "authorization code is missing granted scope"})
		return
	}
	pubPol, polErr := s.effectivePublicationPolicy()
	if polErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error", "error_description": "publication authority policy unavailable"})
		return
	}
	// Narrowly-scoped provisional enrollment settlement (OCL-ENR-002): when
	// exchanging a code on a connection-scoped enrollment issuer, verify the
	// provisional grant rather than requiring an already-active grant; the
	// atomic SettleEnrollmentCodeWithOpaqueRefresh transaction below activates
	// the winning grant, consumes the enrollment, and invalidates competing
	// provisional registrations in one commit.
	isProvisionalEnrollment := s.EnrollmentCap != ""
	if !isProvisionalEnrollment {
		grant, err := s.Store.GetGrant(clientID, s.tenant(), s.RouteID)
		if err != nil || validateGrantPolicyLive(s.Store, grant, s.tenant(), s.RouteID) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "client is not approved for this route"})
			return
		}
		if err := ValidateScopeAuthority(grantedScope, grant, pubPol); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "authorization code scope is no longer permitted"})
			return
		}
	} else {
		if err := ValidateScopeAuthority(grantedScope, nil, pubPol); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "authorization code scope is no longer permitted"})
			return
		}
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
		Scope:    grantedScope,
		Expiry:   time.Now().Add(s.tokenTTL()).Unix(),
		ID:       accessJTI,
	})
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var refresh string
	var pendingOpaque *OpaqueRefresh
	if hasScope(grantedScope, "offline_access") {
		// OCL-PAIR-009: Issue durable, family-bound opaque refresh credentials
		// for BOTH public and confidential clients so replay of a rotated
		// public refresh token atomically revokes its active successor family.
		rtok, rerr := mintOpaqueRefreshToken()
		if rerr != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		famID, ferr := mintRefreshFamilyID()
		if ferr != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		now := time.Now().UTC()
		pendingOpaque = &OpaqueRefresh{
			TokenHash:         HashSecret(rtok),
			FamilyID:          famID,
			ClientID:          clientID,
			Tenant:            s.tenant(),
			Route:             s.RouteID,
			Scope:             grantedScope,
			ExpiresAt:         now.Add(s.refreshTTL()),
			AbsoluteExpiresAt: now.Add(DefaultAbsoluteRefreshTTL),
			LastUsedAt:        now,
		}
		refresh = rtok
	}
	// Atomically consume the authorization code AND persist any prepared opaque
	// refresh token in ONE transaction (OCL-R4-005). For provisional enrollment
	// codes (OCL-ENR-002), settlement atomically consumes the enrollment,
	// activates the winning grant, consumes the code, persists the refresh
	// credential, and revokes competing provisional candidates in one commit.
	if isProvisionalEnrollment {
		_, enr, serr := s.Store.SettleEnrollmentCodeWithOpaqueRefresh(
			HashSecret(s.EnrollmentCap), codeStr, clientID, s.tenant(), s.RouteID, pendingOpaque, time.Now().UTC(),
		)
		if serr != nil {
			_ = s.Store.AuditAuthz("client", s.tenant(), s.RouteID, clientID, "enrollment-redeem", "denied", RedactEnrollmentCap(serr.Error()))
			if errors.Is(serr, ErrInvalidGrant) || errors.Is(serr, ErrEnrollmentExpired) ||
				errors.Is(serr, ErrEnrollmentConsumed) || errors.Is(serr, ErrEnrollmentRevoked) ||
				errors.Is(serr, ErrEnrollmentClientMismatch) || errors.Is(serr, ErrEnrollmentNotFound) ||
				errors.Is(serr, ErrAuthorityRevoked) || errors.Is(serr, ErrPublicationNotFound) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "enrollment authorization code could not be settled"})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error", "error_description": "enrollment code exchange persistence failure"})
			return
		}
		_ = s.Store.AuditAuthz("client", s.tenant(), s.RouteID, clientID, "enrollment-redeem", "ok", "settled enrollment "+enr.ID)
	} else {
		if _, err := s.Store.ConsumeCodeWithOpaqueRefresh(codeStr, clientID, s.tenant(), s.RouteID, pendingOpaque); err != nil {
			if errors.Is(err, ErrInvalidGrant) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": err.Error()})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error", "error_description": "authorization code exchange persistence failure"})
			return
		}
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
	isSynth := IsSyntheticProbeRequest(r)
	_ = s.Store.RecordHostObservation(HostObservation{
		TenantID:       s.tenant(),
		RouteID:        s.RouteID,
		CanonicalURL:   RedactEnrollmentCap(s.RouteURL),
		ClientID:       clientID,
		ClientKind:     ClassifyClientKind(client.RedirectURIs, isSynth),
		Stage:          StageClientAuthorized,
		ResultCategory: "ok",
		IsSynthetic:    isSynth,
		ObservedAt:     time.Now().UTC(),
	})
	writeJSON(w, http.StatusOK, resp)
}
