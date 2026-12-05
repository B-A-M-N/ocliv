package cli

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/B-A-M-N/ocliv/internal/apperr"
	"github.com/B-A-M-N/ocliv/internal/identity"
)

//go:embed ui/index.html
var controlCenterHTML string

//go:embed ui/app.js
var controlCenterJS string

const (
	controlCenterSessionCookie  = "ocliv_cc_session"
	controlCenterMaxBodyBytes   = 64 * 1024
	controlCenterIdleTimeout    = 2 * time.Hour
	controlCenterMaxSessionLife = 8 * time.Hour
	controlCenterBootstrapTTL   = 5 * time.Minute
)

// ControlCenterIdentity is an immutable snapshot of the Control Center's
// active profile identity and relay target (OCL-R17-006). Concurrent API
// readers capture a single snapshot under cc.mu so enrollment transitions
// never race or expose mixed key/keyID/relayURL epochs.
type ControlCenterIdentity struct {
	Key      *identity.KeyPair
	KeyID    string
	RelayURL string
	Revision uint64
}

type controlCenterServer struct {
	mu                 sync.Mutex
	addr               string // host:port bound strictly on 127.0.0.1
	port               int
	bootstrapToken     string
	bootstrapExpiresAt time.Time
	bootstrapUsed      bool
	sessionToken       string
	sessionCreatedAt   time.Time
	sessionLastSeen    time.Time
	sessionRevoked     bool
	csrfToken          string
	relayURL           string
	key                *identity.KeyPair
	keyID              string
	identityRev        uint64
	ops                serviceOps
	auditPath          string
}

func (cc *controlCenterServer) identitySnapshot() ControlCenterIdentity {
	cc.mu.Lock()
	defer cc.mu.Unlock()
	return ControlCenterIdentity{
		Key:      cc.key,
		KeyID:    cc.keyID,
		RelayURL: cc.relayURL,
		Revision: cc.identityRev,
	}
}

func newControlCenterServer(addr, relayURL string, k *identity.KeyPair, keyID string, ops serviceOps) (*controlCenterServer, error) {
	boot, err := randomToken256()
	if err != nil {
		return nil, err
	}
	sess, err := randomToken256()
	if err != nil {
		return nil, err
	}
	csrf, err := randomToken256()
	if err != nil {
		return nil, err
	}
	auditPath := ""
	if dir, _, _, derr := agentFiles(); derr == nil {
		auditPath = filepath.Join(dir, "control-center-audit.jsonl")
	}
	_, portStr, _ := net.SplitHostPort(addr)
	portNum, _ := strconv.Atoi(portStr)
	return &controlCenterServer{
		addr:               addr,
		port:               portNum,
		bootstrapToken:     boot,
		bootstrapExpiresAt: time.Now().Add(controlCenterBootstrapTTL),
		sessionToken:       sess,
		csrfToken:          csrf,
		relayURL:           relayURL,
		key:                k,
		keyID:              keyID,
		ops:                ops,
		auditPath:          auditPath,
	}, nil
}
func (cc *controlCenterServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cc.setSecurityHeaders(w)
	if !cc.validHost(r.Host) {
		writeCCJSON(w, http.StatusForbidden, map[string]string{"error": "invalid Host header"})
		return
	}

	// Single-use bootstrap login: trades ?token=... for an HttpOnly SameSite=Strict session cookie.
	if r.URL.Path == "/auth" && r.Method == http.MethodGet {
		tok := strings.TrimSpace(r.URL.Query().Get("token"))
		cc.mu.Lock()
		now := time.Now()
		ok := !cc.bootstrapUsed && !now.After(cc.bootstrapExpiresAt) && tok != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(cc.bootstrapToken)) == 1
		if ok {
			cc.bootstrapUsed = true
			cc.sessionCreatedAt = now
			cc.sessionLastSeen = now
			cc.sessionRevoked = false
		}
		cc.mu.Unlock()
		if !ok {
			writeCCJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or already-used bootstrap token"})
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     controlCenterSessionCookie,
			Value:    cc.sessionToken,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
		_ = cc.audit("session_bootstrap", "operator", "ok")
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	// Authenticated embedded JS bundle (strict script-src 'self').
	if r.URL.Path == "/app.js" && r.Method == http.MethodGet {
		if !cc.hasValidSession(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = w.Write([]byte(controlCenterJS))
		return
	}

	// Authenticated HTML shell.
	if r.URL.Path == "/" && r.Method == http.MethodGet {
		if !cc.hasValidSession(r) {
			http.Error(w, "Ocliv Control Center requires an authenticated local operator session. Launch via `ocliv ui`.", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		html := strings.Replace(controlCenterHTML, "</head>", fmt.Sprintf(`<meta name="ocliv-csrf" content="%s"></head>`, cc.csrfToken), 1)
		_, _ = w.Write([]byte(html))
		return
	}

	// All /api/* endpoints require an authenticated operator session.
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		http.NotFound(w, r)
		return
	}
	if !cc.hasValidSession(r) {
		writeCCJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized session"})
		return
	}
	if r.Method != http.MethodGet {
		if !cc.validOrigin(r) {
			writeCCJSON(w, http.StatusForbidden, map[string]string{"error": "invalid Origin header"})
			return
		}
		if !cc.hasValidCSRF(r) {
			writeCCJSON(w, http.StatusForbidden, map[string]string{"error": "missing or invalid CSRF token"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, controlCenterMaxBodyBytes)
	}

	cc.handleAPI(w, r)
}
func installDesktopShortcut() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	exe, err := os.Executable()
	if err != nil {
		exe = "ocliv"
	}
	dir := filepath.Join(home, ".local", "share", "applications")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	dest := filepath.Join(dir, "ocliv-control-center.desktop")
	content := fmt.Sprintf(`[Desktop Entry]
Type=Application
Name=Ocliv Control Center
GenericName=Local MCP & Tunnel Operator Interface
Comment=Manage Ocliv services, approve AI connections, and configure agent permissions
Exec=%s ui
Terminal=false
Categories=Network;Utility;Development;
StartupNotify=true
`, exe)
	if err := os.WriteFile(dest, []byte(content), 0o644); err != nil {
		return "", err
	}
	return dest, nil
}
func cmdUI(argv []string) int {
	port := 0
	noBrowser := false
	installShortcutOnly := false
	for i := 0; i < len(argv); i++ {
		switch {
		case argv[i] == "--help" || argv[i] == "-h":
			fmt.Println("usage: ocliv ui [--port PORT] [--no-browser] [--install-shortcut]")
			return apperr.ExitOK
		case argv[i] == "--no-browser":
			noBrowser = true
		case argv[i] == "--install-shortcut":
			installShortcutOnly = true
		case argv[i] == "--port" || strings.HasPrefix(argv[i], "--port="):
			v, ok := mcpFlagValue(argv, &i, "port")
			if !ok {
				return apperr.ExitCLIValidation
			}
			p, err := strconv.Atoi(v)
			if err != nil || p < 0 || p > 65535 {
				fmt.Fprintf(os.Stderr, "invalid --port %q\n", v)
				return apperr.ExitCLIValidation
			}
			port = p
		default:
			fmt.Fprintf(os.Stderr, "unknown flag %q\n", argv[i])
			return apperr.ExitCLIValidation
		}
	}
	if installShortcutOnly {
		dest, err := installDesktopShortcut()
		if err != nil {
			fmt.Fprintf(os.Stderr, "install-shortcut failed: %v\n", err)
			return apperr.ExitInternal
		}
		fmt.Printf("Installed Ocliv Control Center desktop shortcut: %s\n", dest)
		return apperr.ExitOK
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		fmt.Fprintf(os.Stderr, "ocliv ui: listen loopback failed: %v\n", err)
		return apperr.ExitInternal
	}
	defer ln.Close()

	k, keyID, _ := loadKey()
	relayURL := agentRelayURL()
	cc, err := newControlCenterServer(ln.Addr().String(), relayURL, k, keyID, defaultServiceOps())
	if err != nil {
		fmt.Fprintf(os.Stderr, "ocliv ui: %v\n", err)
		return apperr.ExitInternal
	}
	srv := &http.Server{
		Handler:           cc,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	launchURL := fmt.Sprintf("http://%s/auth?token=%s", ln.Addr().String(), cc.bootstrapToken)
	fmt.Printf("Ocliv Control Center listening on http://%s (loopback-only)\n", ln.Addr().String())
	if !noBrowser {
		if err := openControlCenterBrowser(launchURL); err != nil {
			fmt.Fprintf(os.Stderr, "ocliv ui: could not launch browser automatically (%v)\n", err)
			fmt.Printf("Open in browser (single-use login link): %s\n", launchURL)
		}
	} else {
		fmt.Printf("Open in browser (single-use login link): %s\n", launchURL)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "ocliv ui: %v\n", err)
		return apperr.ExitInternal
	}
	return apperr.ExitOK
}

// openControlCenterBrowser detects an available platform browser launcher and
// verifies that it starts cleanly (OCL-UX-001). On failure the caller prints
// the single-use loopback login URL without requiring a restart.
func openControlCenterBrowser(launchURL string) error {
	candidates := [][]string{
		{"xdg-open", launchURL},
		{"gio", "open", launchURL},
		{"sensible-browser", launchURL},
		{"open", launchURL},
	}
	var errs []string
	for _, args := range candidates {
		path, err := exec.LookPath(args[0])
		if err != nil {
			continue
		}
		cmd := exec.Command(path, args[1:]...)
		if err := cmd.Start(); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", args[0], err))
			continue
		}
		// Wait briefly for immediate launcher failures (e.g. headless session
		// where xdg-open exits non-zero right away) and continue trying
		// remaining launchers instead of aborting on the first failure (OCL-RR-UX-007).
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s exited: %v", args[0], err))
				continue
			}
			return nil
		case <-time.After(400 * time.Millisecond):
			return nil
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("all browser launchers failed (%s)", strings.Join(errs, "; "))
	}
	return fmt.Errorf("no supported browser launcher found in PATH")
}
