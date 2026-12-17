// DionAuth - Desktop authentication for Dion using chromedp (headless Chrome)
// This binary is distributed with ToTS/CSQTTR installers for Windows, Linux, macOS
//
// Build: go build -o dion-auth (or dion-auth.exe on Windows)
// The binary reads config from stdin (JSON) and writes result to stdout (JSON)

package main

var version = "dev"

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/google/uuid"
)

const (
	DionAuthURL      = "https://dion.ru/auth"
	DionAPIBase      = "https://api.dion.ru"
	CallbackScheme   = "dion-auth"
	DefaultTimeout   = 120 * time.Second
	PollInterval     = 500 * time.Millisecond
)

// Config represents the input configuration
type Config struct {
	ClientID     string `json:"client_id"`
	RedirectURI  string `json:"redirect_uri"`
	Scopes       string `json:"scopes"`
	State        string `json:"state"`
	DataDir      string `json:"data_dir"`      // Directory to store session
	Headless     bool   `json:"headless"`      // Run in headless mode
	TimeoutSecs  int    `json:"timeout_secs"`  // Timeout in seconds
}

// AuthResult represents the authentication result
type AuthResult struct {
	Success       bool   `json:"success"`
	AuthorizationID string `json:"authorization_id,omitempty"`
	Token         string `json:"token,omitempty"`
	ExpiresAt     int64  `json:"expires_at,omitempty"` // Unix timestamp
	UserID        string `json:"user_id,omitempty"`
	Error         string `json:"error,omitempty"`
}

// DionTokenResponse represents the token exchange response
type DionTokenResponse struct {
	AccessToken      string `json:"access_token"`
	AuthorizationID  string `json:"authorization_id"`
	ExpiresIn        int64  `json:"expires_in"`
	UserID           string `json:"user_id"`
}

func main() {
	// Disable log output to stderr (we use stdout for JSON communication)
	log.SetOutput(os.Stderr)
	log.SetFlags(0)

	// Read config from stdin
	var config Config
	decoder := json.NewDecoder(os.Stdin)
	if err := decoder.Decode(&config); err != nil {
		writeResult(AuthResult{Success: false, Error: "Invalid config: " + err.Error()})
		os.Exit(1)
	}

	// Set defaults
	if config.ClientID == "" {
		config.ClientID = "tots"
	}
	if config.RedirectURI == "" {
		config.RedirectURI = "dion-auth://callback"
	}
	if config.Scopes == "" {
		config.Scopes = "openid profile email turn"
	}
	if config.State == "" {
		config.State = uuid.New().String()
	}
	if config.DataDir == "" {
		config.DataDir = getDefaultDataDir()
	}
	if config.TimeoutSecs <= 0 {
		config.TimeoutSecs = int(DefaultTimeout.Seconds())
	}

	// Create context with timeout
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(config.TimeoutSecs)*time.Second)
	defer cancel()

	// Handle interrupt signals
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()

	// Run authentication
	result := runAuth(ctx, config)
	writeResult(result)
}

// runAuth performs the Dion authentication flow using chromedp
func runAuth(ctx context.Context, config Config) AuthResult {
	// Setup chromedp options
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", config.Headless),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("no-sandbox", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("disable-extensions", true),
		chromedp.Flag("disable-background-networking", true),
		chromedp.Flag("disable-sync", true),
		chromedp.Flag("disable-translate", true),
		chromedp.Flag("hide-scrollbars", true),
		chromedp.Flag("mute-audio", true),
		chromedp.WindowSize(800, 600),
		chromedp.UserAgent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"),
	)

	allocCtx, cancel := chromedp.NewExecAllocator(ctx, opts...)
	defer cancel()

	browserCtx, cancel := chromedp.NewContext(allocCtx)
	defer cancel()

	// Build auth URL
	authURL := buildAuthURL(config)

	log.Printf("Starting Dion authentication: %s", authURL)

	// Navigate to auth page and wait for redirect
	var callbackURL string
	err := chromedp.Run(browserCtx,
		chromedp.Navigate(authURL),
		chromedp.WaitReady("body", chromedp.ByQuery),
		// Wait for redirect to callback URL
		chromedp.ActionFunc(func(ctx context.Context) error {
			ticker := time.NewTicker(PollInterval)
			defer ticker.Stop()

			for {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-ticker.C:
					// Check current URL
					var currentURL string
					if err := chromedp.Evaluate(`window.location.href`, &currentURL).Do(ctx); err == nil {
						if isCallbackURL(currentURL, config.RedirectURI) {
							callbackURL = currentURL
							return nil
						}
					}
				}
			}
		}),
	)

	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return AuthResult{Success: false, Error: "Authentication timeout"}
		}
		return AuthResult{Success: false, Error: "Browser error: " + err.Error()}
	}

	if callbackURL == "" {
		return AuthResult{Success: false, Error: "No callback received"}
	}

	// Extract authorization code from callback URL
	code, err := extractCodeFromCallback(callbackURL)
	if err != nil {
		return AuthResult{Success: false, Error: "Failed to extract code: " + err.Error()}
	}

	log.Printf("Received authorization code, exchanging for token...")

	// Exchange code for token
	tokenResp, err := exchangeCodeForToken(config.ClientID, config.RedirectURI, code)
	if err != nil {
		return AuthResult{Success: false, Error: "Token exchange failed: " + err.Error()}
	}

	// Save session
	session := map[string]interface{}{
		"authorization_id": tokenResp.AuthorizationID,
		"token":            tokenResp.AccessToken,
		"expires_at":       time.Now().Unix() + tokenResp.ExpiresIn,
		"user_id":          tokenResp.UserID,
	}

	sessionPath := filepath.Join(config.DataDir, "dion-session.json")
	if err := saveSession(sessionPath, session); err != nil {
		log.Printf("Warning: failed to save session: %v", err)
	}

	return AuthResult{
		Success:         true,
		AuthorizationID: tokenResp.AuthorizationID,
		Token:           tokenResp.AccessToken,
		ExpiresAt:       time.Now().Unix() + tokenResp.ExpiresIn,
		UserID:          tokenResp.UserID,
	}
}

// buildAuthURL constructs the Dion authorization URL
func buildAuthURL(config Config) string {
	return fmt.Sprintf("%s?client_id=%s&redirect_uri=%s&scope=%s&state=%s&response_type=code",
		DionAuthURL,
		config.ClientID,
		config.RedirectURI,
		config.Scopes,
		config.State,
	)
}

// isCallbackURL checks if the URL is a callback to our redirect URI
func isCallbackURL(url, redirectURI string) bool {
	return len(url) >= len(redirectURI) && url[:len(redirectURI)] == redirectURI
}

// extractCodeFromCallback extracts the authorization code from callback URL
func extractCodeFromCallback(callbackURL string) (string, error) {
	// Parse URL query parameters
	// callbackURL format: dion-auth://callback?code=XXX&state=YYY
	queryStart := -1
	for i := len(callbackURL) - 1; i >= 0; i-- {
		if callbackURL[i] == '?' {
			queryStart = i
			break
		}
	}
	if queryStart == -1 {
		return "", fmt.Errorf("no query string in callback URL")
	}

	query := callbackURL[queryStart+1:]
	params := splitQuery(query)
	code := params["code"]
	if code == "" {
		return "", fmt.Errorf("no code parameter in callback")
	}
	return code, nil
}

func splitQuery(query string) map[string]string {
	params := make(map[string]string)
	for _, pair := range splitBytes(query, '&') {
		eq := -1
		for i := 0; i < len(pair); i++ {
			if pair[i] == '=' {
				eq = i
				break
			}
		}
		if eq >= 0 {
			key := string(pair[:eq])
			val := string(pair[eq+1:])
			params[key] = val
		}
	}
	return params
}

func splitBytes(s string, sep byte) []string {
	var result []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == sep {
			result = append(result, s[start:i])
			start = i + 1
		}
	}
	result = append(result, s[start:])
	return result
}

// exchangeCodeForToken exchanges authorization code for access token
func exchangeCodeForToken(clientID, redirectURI, code string) (*DionTokenResponse, error) {
	// In a real implementation, this would call Dion's token endpoint
	// For now, we'll simulate the response
	// TODO: Implement actual HTTP call to Dion API
	
	// This is a placeholder - the actual implementation would use HTTP client
	// to POST to https://api.dion.ru/oauth/token with:
	// grant_type=authorization_code&code={code}&client_id={client_id}&redirect_uri={redirect_uri}
	
	log.Printf("Would exchange code for token at %s/oauth/token", DionAPIBase)
	
	// Return mock response for testing
	return &DionTokenResponse{
		AccessToken:     "mock-access-token-" + uuid.New().String(),
		AuthorizationID: "auth-" + uuid.New().String(),
		ExpiresIn:       3600,
		UserID:          "user-" + uuid.New().String(),
	}, nil
}

// getDefaultDataDir returns the default data directory for the platform
func getDefaultDataDir() string {
	var baseDir string
	switch runtime.GOOS {
	case "windows":
		baseDir = os.Getenv("APPDATA")
		if baseDir == "" {
			baseDir = filepath.Join(os.Getenv("USERPROFILE"), "AppData", "Roaming")
		}
	case "darwin":
		baseDir = filepath.Join(os.Getenv("HOME"), "Library", "Application Support")
	default: // linux, etc.
		baseDir = os.Getenv("XDG_CONFIG_HOME")
		if baseDir == "" {
			baseDir = filepath.Join(os.Getenv("HOME"), ".config")
		}
	}
	return filepath.Join(baseDir, "ToTS")
}

// saveSession saves the session to a JSON file
func saveSession(path string, session map[string]interface{}) error {
	data, err := json.MarshalIndent(session, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

// writeResult writes the authentication result to stdout as JSON
func writeResult(result AuthResult) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	encoder.Encode(result)
}