// DionAuth - Desktop authentication for Dion using chromedp (headless Chrome)
//
// This binary is distributed with the ToTS/CSQTTR installers for Windows,
// Linux and macOS. It signs the user in to Dion, asks the Dion API for a
// TURN allocation with that account and writes both the session and the
// allocation to disk:
//
//	dion-session.json - OAuth session (token + authorization id)
//	dion-turn.json    - TURN allocation in the shared "assignments" layout
//
// The native tunnel cores read dion-turn.json when the tunnel starts, so the
// credentials are always obtained *before* the VPN is up.
//
// The binary reads its configuration from stdin (JSON) and writes the result
// to stdout (JSON); progress goes to stderr.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/google/uuid"
)

const (
	DionAuthURL    = "https://dion.ru/auth"
	DionAPIBase    = "https://api.dion.ru"
	DionTokenPath  = "/oauth/token"
	DionTurnPath   = "/v1/turn/allocate"
	DefaultTimeout = 120 * time.Second
	PollInterval   = 500 * time.Millisecond
)

// Config is the input configuration read from stdin.
type Config struct {
	ClientID    string `json:"client_id"`
	RedirectURI string `json:"redirect_uri"`
	Scopes      string `json:"scopes"`
	State       string `json:"state"`
	DataDir     string `json:"data_dir"`
	Headless    bool   `json:"headless"`
	TimeoutSecs int    `json:"timeout_secs"`
	// Peer is the tunnel server address the allocation is requested for.
	Peer string `json:"peer"`
	// UseSrtp asks Dion for an SRTP capable relay.
	UseSrtp bool `json:"use_srtp"`
	// TurnFile overrides the path of the written TURN allocation.
	TurnFile string `json:"turn_file"`
}

// AuthResult is the result printed to stdout.
type AuthResult struct {
	Success         bool     `json:"success"`
	AuthorizationID string   `json:"authorization_id,omitempty"`
	Token           string   `json:"token,omitempty"`
	ExpiresAt       int64    `json:"expires_at,omitempty"`
	UserID          string   `json:"user_id,omitempty"`
	TurnFile        string   `json:"turn_file,omitempty"`
	TurnURLs        []string `json:"turn_urls,omitempty"`
	Error           string   `json:"error,omitempty"`
}

// DionTokenResponse is the token exchange response.
type DionTokenResponse struct {
	AccessToken     string `json:"access_token"`
	AuthorizationID string `json:"authorization_id"`
	ExpiresIn       int64  `json:"expires_in"`
	UserID          string `json:"user_id"`
}

// DionTurnServer describes one relay returned by Dion.
type DionTurnServer struct {
	Address   string   `json:"address"`
	Addresses []string `json:"addresses"`
	Username  string   `json:"username"`
	Password  string   `json:"password"`
	Region    string   `json:"region"`
	Transport string   `json:"transport"`
}

// DionTurnResponse is the allocation response.
type DionTurnResponse struct {
	TurnServers  []DionTurnServer `json:"turn_servers"`
	QuotaKey     string           `json:"quota_key"`
	RefreshAfter int64            `json:"refresh_after"`
}

// DionAssignment mirrors the layout used by the native cores.
type DionAssignment struct {
	Username  string   `json:"username"`
	Password  string   `json:"password"`
	URLs      []string `json:"urls"`
	ExpiresAt int64    `json:"expires_at"`
}

// DionTurnDocument is the file written next to the session.
type DionTurnDocument struct {
	Username    string           `json:"username"`
	Password    string           `json:"password"`
	URLs        []string         `json:"urls"`
	ExpiresAt   int64            `json:"expires_at"`
	Assignments []DionAssignment `json:"assignments"`
}

// credentials bundles the OAuth session and the TURN allocation.
type credentials struct {
	AuthorizationID string
	Token           string
	ExpiresIn       int64
	UserID          string
	TurnUsername    string
	TurnPassword    string
	TurnURLs        []string
	TurnExpiresAt   int64
}

func main() {
	log.SetOutput(os.Stderr)
	log.SetFlags(0)

	var config Config
	if err := json.NewDecoder(os.Stdin).Decode(&config); err != nil {
		writeResult(AuthResult{Success: false, Error: "Invalid config: " + err.Error()})
		os.Exit(1)
	}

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
		config.DataDir = defaultDataDir()
	}
	if config.TimeoutSecs <= 0 {
		config.TimeoutSecs = int(DefaultTimeout.Seconds())
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(config.TimeoutSecs)*time.Second)
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		cancel()
	}()

	writeResult(run(ctx, config))
}

func run(ctx context.Context, config Config) AuthResult {
	code, err := authenticate(ctx, config)
	if err != nil {
		log.Printf("Dion authentication failed: %v", err)
		return AuthResult{Success: false, Error: err.Error()}
	}

	log.Printf("Dion authorization granted, allocating TURN...")
	turn, err := allocateTurn(config, code)
	if err != nil {
		log.Printf("Dion TURN allocation failed: %v", err)
		return AuthResult{Success: false, Error: err.Error()}
	}

	if err := os.MkdirAll(config.DataDir, 0o700); err != nil {
		return AuthResult{Success: false, Error: err.Error()}
	}

	sessionPath := filepath.Join(config.DataDir, "dion-session.json")
	if err := writeJSON(sessionPath, map[string]interface{}{
		"authorization_id": turn.AuthorizationID,
		"token":            turn.Token,
		"expires_at":       time.Now().Unix() + turn.ExpiresIn,
		"user_id":          turn.UserID,
	}); err != nil {
		return AuthResult{Success: false, Error: err.Error()}
	}

	turnPath := config.TurnFile
	if turnPath == "" {
		turnPath = filepath.Join(config.DataDir, "dion-turn.json")
	}
	if err := writeTurnFile(turnPath, turn); err != nil {
		return AuthResult{Success: false, Error: err.Error()}
	}

	log.Printf("Dion session and TURN allocation written to %s", config.DataDir)
	return AuthResult{
		Success:         true,
		AuthorizationID: turn.AuthorizationID,
		Token:           turn.Token,
		ExpiresAt:       time.Now().Unix() + turn.ExpiresIn,
		UserID:          turn.UserID,
		TurnFile:        turnPath,
		TurnURLs:        turn.TurnURLs,
	}
}

// authenticate drives the browser through the Dion login page and returns
// the authorization code from the redirect.
func authenticate(ctx context.Context, config Config) (string, error) {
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
		chromedp.WindowSize(900, 700),
	)

	allocCtx, cancelAlloc := chromedp.NewExecAllocator(ctx, opts...)
	defer cancelAlloc()

	browserCtx, cancelBrowser := chromedp.NewContext(allocCtx)
	defer cancelBrowser()

	authURL := fmt.Sprintf("%s?client_id=%s&redirect_uri=%s&scope=%s&response_type=code&state=%s",
		DionAuthURL,
		url.QueryEscape(config.ClientID),
		url.QueryEscape(config.RedirectURI),
		url.QueryEscape(config.Scopes),
		url.QueryEscape(config.State),
	)

	log.Printf("Opening %s", authURL)

	var callback string
	err := chromedp.Run(browserCtx,
		chromedp.Navigate(authURL),
		chromedp.WaitReady("body", chromedp.ByQuery),
		chromedp.ActionFunc(func(actionCtx context.Context) error {
			ticker := time.NewTicker(PollInterval)
			defer ticker.Stop()
			for {
				select {
				case <-actionCtx.Done():
					return actionCtx.Err()
				case <-ticker.C:
					current := ""
					if err := chromedp.Evaluate(`window.location.href`, &current).Do(actionCtx); err != nil {
						continue
					}
					if strings.HasPrefix(current, config.RedirectURI) {
						callback = current
						return nil
					}
				}
			}
		}),
	)
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return "", fmt.Errorf("authentication timeout")
		}
		return "", err
	}
	if callback == "" {
		return "", fmt.Errorf("no callback received")
	}

	parsed, err := url.Parse(callback)
	if err != nil {
		return "", fmt.Errorf("invalid callback URL: %w", err)
	}
	if errorCode := parsed.Query().Get("error"); errorCode != "" {
		return "", fmt.Errorf("Dion returned error: %s", errorCode)
	}
	code := parsed.Query().Get("code")
	if code == "" {
		return "", fmt.Errorf("no authorization code in callback")
	}
	return code, nil
}

// allocateTurn exchanges the code for a token and asks Dion for TURN relays.
func allocateTurn(config Config, code string) (credentials, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("client_id", config.ClientID)
	form.Set("redirect_uri", config.RedirectURI)

	var token DionTokenResponse
	if err := postJSON(DionAPIBase+DionTokenPath, form.Encode(), "", &token); err != nil {
		return credentials{}, err
	}
	if token.AccessToken == "" || token.AuthorizationID == "" {
		return credentials{}, fmt.Errorf("Dion did not return an access token")
	}

	payload := map[string]interface{}{
		"authorization_id": token.AuthorizationID,
		"peer":             config.Peer,
		"use_srtp":         config.UseSrtp,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return credentials{}, err
	}

	var turn DionTurnResponse
	if err := postJSON(DionAPIBase+DionTurnPath, string(body), token.AccessToken, &turn); err != nil {
		return credentials{}, err
	}
	if len(turn.TurnServers) == 0 {
		return credentials{}, fmt.Errorf("Dion did not return a TURN relay")
	}

	server := turn.TurnServers[0]
	if server.Username == "" || server.Password == "" {
		return credentials{}, fmt.Errorf("Dion returned a TURN relay without credentials")
	}

	urls := make([]string, 0, len(server.Addresses)+1)
	for _, address := range server.Addresses {
		if address == "" {
			continue
		}
		urls = append(urls, "turn:"+address)
	}
	if server.Address != "" {
		urls = append(urls, "turn:"+server.Address)
	}
	if len(urls) == 0 {
		return credentials{}, fmt.Errorf("Dion returned a TURN relay without an address")
	}

	expiresAt := turn.RefreshAfter
	if expiresAt <= 0 {
		expiresAt = time.Now().Unix() + 600
	}

	return credentials{
		AuthorizationID: token.AuthorizationID,
		Token:           token.AccessToken,
		ExpiresIn:       token.ExpiresIn,
		UserID:          token.UserID,
		TurnUsername:    server.Username,
		TurnPassword:    server.Password,
		TurnURLs:        urls,
		TurnExpiresAt:   expiresAt,
	}, nil
}

// postJSON performs a request and decodes the JSON answer.
func postJSON(endpoint, body, token string, out interface{}) error {
	request, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewBufferString(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}

	client := &http.Client{Timeout: 30 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()

	data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		var failure struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		if json.Unmarshal(data, &failure) == nil && failure.Error != "" {
			if failure.Description != "" {
				return fmt.Errorf("Dion API: %s (%s)", failure.Error, failure.Description)
			}
			return fmt.Errorf("Dion API: %s", failure.Error)
		}
		return fmt.Errorf("Dion API: HTTP %d", response.StatusCode)
	}
	return json.Unmarshal(data, out)
}

// writeTurnFile stores the allocation in the layout the cores expect.
func writeTurnFile(path string, turn credentials) error {
	assignment := DionAssignment{
		Username:  turn.TurnUsername,
		Password:  turn.TurnPassword,
		URLs:      turn.TurnURLs,
		ExpiresAt: turn.TurnExpiresAt,
	}
	document := DionTurnDocument{
		Username:    turn.TurnUsername,
		Password:    turn.TurnPassword,
		URLs:        turn.TurnURLs,
		ExpiresAt:   turn.TurnExpiresAt,
		Assignments: []DionAssignment{assignment},
	}
	return writeJSON(path, document)
}

func writeJSON(path string, value interface{}) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	if parent := filepath.Dir(path); parent != "" {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return err
		}
	}
	temp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	if err := os.WriteFile(temp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		_ = os.Remove(temp)
		return err
	}
	return nil
}

func defaultDataDir() string {
	var base string
	switch runtime.GOOS {
	case "windows":
		base = os.Getenv("APPDATA")
		if base == "" {
			base = filepath.Join(os.Getenv("USERPROFILE"), "AppData", "Roaming")
		}
	case "darwin":
		base = filepath.Join(os.Getenv("HOME"), "Library", "Application Support")
	default:
		base = os.Getenv("XDG_CONFIG_HOME")
		if base == "" {
			base = filepath.Join(os.Getenv("HOME"), ".config")
		}
	}
	return filepath.Join(base, "LaLune")
}

func writeResult(result AuthResult) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(result)
}
