// Device authorization grant — RFC 8628 shape adapted to the EveryAPI API envelope (`{success, message, data}`). The CLI starts a flow, renders the user_code + verification_uri to the terminal, then polls until the user confirms in their browser.
package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// DeviceAuthStart kicks off a new device-auth flow. The returned payload has the user-facing user_code and the URL the user must visit; the device_code is the CLI's polling identity (not shown to the user).
type DeviceAuthStartResp struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

func (c *Client) DeviceAuthStart(ctx context.Context) (*DeviceAuthStartResp, error) {
	var env struct {
		Success bool                `json:"success"`
		Message string              `json:"message"`
		Data    DeviceAuthStartResp `json:"data"`
	}
	if err := c.do(ctx, "POST", "/api/cli/device-auth-start", nil, &env); err != nil {
		return nil, err
	}
	if !env.Success {
		return nil, fmt.Errorf("device-auth-start: %s", env.Message)
	}
	return &env.Data, nil
}

// DeviceClient identifies a first-party client that asks the gateway for a revocable, full-scope per-device token (an `eadt_` bearer) instead of the account's shared AccessToken. Name is the gateway's client identifier (for example "cli"); DeviceName is a human-readable machine name the gateway sanitizes and folds into the token's label in the dashboard's device list.
type DeviceClient struct {
	Name       string
	DeviceName string
}

// ErrDeviceAuthStartRejected is returned by DeviceAuthStartForClient only when the gateway refuses the requested client or scope, which is how a gateway that predates the client answers. Callers can fall back to DeviceAuthStart, which every gateway accepts. Any other `success:false` envelope (a state-store or token-mint failure, for example) is returned as a plain error instead, so a transient failure on a gateway that does support the client never silently downgrades the login to the shared AccessToken. Message carries the gateway's localized wording.
type ErrDeviceAuthStartRejected struct{ Message string }

func (e *ErrDeviceAuthStartRejected) Error() string { return "device-auth-start: " + e.Message }

// invalidScopeMessages is every translation of the gateway's `cli.invalid_scope` message (backend/internal/i18n/locales/*.yaml). The envelope carries no machine-readable code, and a gateway that predates a client can only say so with this message, so the translated text is the signal. The set is closed: gateways that know the client never send it for a well-formed request.
var invalidScopeMessages = map[string]struct{}{
	"Invalid token scope":              {},
	"无效的令牌作用域":                         {},
	"無效的權杖作用域":                         {},
	"無効なトークンスコープ":                      {},
	"유효하지 않은 토큰 범위":                    {},
	"Ámbito de token no válido":        {},
	"Portée de jeton invalide":         {},
	"Ungültiger Token-Geltungsbereich": {},
}

func isInvalidScopeMessage(msg string) bool {
	_, ok := invalidScopeMessages[strings.TrimSpace(msg)]
	return ok
}

type deviceAuthStartForClientWire struct {
	Scope      string `json:"scope"`
	Client     string `json:"client"`
	DeviceName string `json:"device_name,omitempty"`
}

// DeviceAuthStartForClient starts a device-auth flow that, once approved, yields a revocable full-scope device token for the given client rather than the shared AccessToken. A gateway that predates per-client tokens either ignores the extra fields (and the poll then returns the AccessToken, exactly as DeviceAuthStart would) or refuses the client with *ErrDeviceAuthStartRejected; a gateway without the device-auth endpoint answers 404, surfaced as an *APIError.
func (c *Client) DeviceAuthStartForClient(ctx context.Context, client DeviceClient) (*DeviceAuthStartResp, error) {
	var env struct {
		Success bool                `json:"success"`
		Message string              `json:"message"`
		Data    DeviceAuthStartResp `json:"data"`
	}
	body := deviceAuthStartForClientWire{Scope: "full", Client: client.Name, DeviceName: client.DeviceName}
	if err := c.do(ctx, "POST", "/api/cli/device-auth-start", body, &env); err != nil {
		return nil, err
	}
	if !env.Success {
		if isInvalidScopeMessage(env.Message) {
			return nil, &ErrDeviceAuthStartRejected{Message: env.Message}
		}
		return nil, fmt.Errorf("device-auth-start: %s", env.Message)
	}
	return &env.Data, nil
}

// DeviceAuthPollState differentiates "keep polling" from terminal states. The success case carries the access token; the slowdown case asks the CLI to lengthen its polling interval.
type DeviceAuthPollState int

const (
	PollPending DeviceAuthPollState = iota
	PollSlowDown
	PollExpired
	PollDenied
	PollAuthorized
)

type DeviceAuthPollResult struct {
	State       DeviceAuthPollState
	AccessToken string
	UserID      int
	Username    string
}

// ErrDeviceAuthExpired is the sentinel returned by PollUntilDone when the device code TTL elapses before the user confirms. cmd/login renders it as a friendly "took too long, try again".
var ErrDeviceAuthExpired = errors.New("device authorization expired")

// ErrDeviceAuthDenied is returned when the user explicitly denies on the web confirmation page.
var ErrDeviceAuthDenied = errors.New("device authorization denied")

// ErrDeviceAuthRegionBlocked is returned when the gateway refuses to mint a
// device credential for a mainland-China IP. The browser confirmation can
// still complete before the polling request is rejected, so this needs its
// own terminal state instead of looking like a transient gateway outage.
var ErrDeviceAuthRegionBlocked = errors.New("device authorization is unavailable from mainland China")

// pollTransientRetryBudget caps how many consecutive transport-level errors PollUntilDone will absorb before giving up. Three matches the worst-case browser flakiness (DNS retry + reconnect + reissue) without masking a permanent backend outage indefinitely.
const pollTransientRetryBudget = 3

type deviceAuthPollWire struct {
	Status      string `json:"status"`
	AccessToken string `json:"access_token,omitempty"`
	UserID      int    `json:"user_id,omitempty"`
	Username    string `json:"username,omitempty"`
}

// DeviceAuthPoll makes one poll request. Use PollUntilDone for the full loop — this is exported for testability.
func (c *Client) DeviceAuthPoll(ctx context.Context, deviceCode string) (*DeviceAuthPollResult, error) {
	var env struct {
		Success bool               `json:"success"`
		Message string             `json:"message"`
		Data    deviceAuthPollWire `json:"data"`
	}
	body := map[string]string{"device_code": deviceCode}
	if err := c.do(ctx, "POST", "/api/cli/device-auth-poll", body, &env); err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden {
			return nil, ErrDeviceAuthRegionBlocked
		}
		return nil, err
	}
	if !env.Success {
		return nil, fmt.Errorf("device-auth-poll: %s", env.Message)
	}
	out := &DeviceAuthPollResult{
		AccessToken: env.Data.AccessToken,
		UserID:      env.Data.UserID,
		Username:    env.Data.Username,
	}
	switch env.Data.Status {
	case "pending":
		out.State = PollPending
	case "slow_down":
		out.State = PollSlowDown
	case "expired":
		out.State = PollExpired
	case "denied":
		out.State = PollDenied
	case "authorized":
		out.State = PollAuthorized
	default:
		return nil, fmt.Errorf("device-auth-poll: unknown status %q", env.Data.Status)
	}
	return out, nil
}

// PollUntilDone runs the poll loop with adaptive backoff until the flow terminates (success, expiry, deny) or the context is canceled. The poller may briefly outlast `expiresIn` if the server says "slow_down" — that's fine, expiry returns the same sentinel.
//
// Transient HTTP errors (network blip, DNS hiccup, captive-portal drop) are retried in-place rather than aborted: the user is at the browser approving the code, a 2-second loss of connectivity should not kill `everyapi login`. We retry up to `pollTransientRetryBudget` times before propagating; a definitive server response (APIError) is returned immediately so a real "bad request" doesn't get masked by retries.
func (c *Client) PollUntilDone(ctx context.Context, deviceCode string, initialIntervalSecs int) (*DeviceAuthPollResult, error) {
	interval := time.Duration(initialIntervalSecs) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	transientFails := 0
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
		res, err := c.DeviceAuthPoll(ctx, deviceCode)
		if err != nil {
			// A server-side error is definitive (the server told us something — bad request, gone, etc.); surface it.
			if errors.Is(err, ErrDeviceAuthRegionBlocked) || errors.As(err, new(*APIError)) {
				return nil, err
			}
			// Network-level error — try again unless we've burnt the budget. The context cancellation case is handled above at the top of the loop, so this only ever retries transient transport failures.
			transientFails++
			if transientFails > pollTransientRetryBudget {
				return nil, err
			}
			continue
		}
		// Reset the transient counter on any successful poll — "pending" answers count as healthy.
		transientFails = 0
		switch res.State {
		case PollAuthorized:
			return res, nil
		case PollExpired:
			return nil, ErrDeviceAuthExpired
		case PollDenied:
			return nil, ErrDeviceAuthDenied
		case PollSlowDown:
			interval += 5 * time.Second
		case PollPending:
			// keep current interval
		}
	}
}

// ErrCLIAuthCodeInvalid is returned by RedeemCLIAuthCode when the gateway rejects the code: unknown, expired, already used, or malformed. The gateway deliberately answers all four the same way, so the caller can only ask for a fresh code. Message carries the gateway's localized wording.
type ErrCLIAuthCodeInvalid struct{ Message string }

func (e *ErrCLIAuthCodeInvalid) Error() string { return e.Message }

// RedeemCLIAuthCode exchanges a one-time code generated on the dashboard for the account's management credential. The result has the same shape as an authorized DeviceAuthPoll, so callers persist it the same way. A gateway that predates the endpoint answers 404, surfaced as an *APIError.
func (c *Client) RedeemCLIAuthCode(ctx context.Context, code string) (*DeviceAuthPollResult, error) {
	return c.redeemCLIAuthCode(ctx, map[string]string{"code": code})
}

type cliAuthCodeRedeemForClientWire struct {
	Code       string `json:"code"`
	Client     string `json:"client"`
	DeviceName string `json:"device_name,omitempty"`
}

// RedeemCLIAuthCodeForClient exchanges a one-time dashboard code for a revocable full-scope device token for the given client instead of the shared AccessToken. A gateway that predates per-client tokens ignores the extra fields and returns the AccessToken, exactly as RedeemCLIAuthCode would; errors are reported the same way as RedeemCLIAuthCode's.
func (c *Client) RedeemCLIAuthCodeForClient(ctx context.Context, code string, client DeviceClient) (*DeviceAuthPollResult, error) {
	return c.redeemCLIAuthCode(ctx, cliAuthCodeRedeemForClientWire{Code: code, Client: client.Name, DeviceName: client.DeviceName})
}

func (c *Client) redeemCLIAuthCode(ctx context.Context, body any) (*DeviceAuthPollResult, error) {
	var env struct {
		Success bool               `json:"success"`
		Message string             `json:"message"`
		Data    deviceAuthPollWire `json:"data"`
	}
	if err := c.do(ctx, "POST", "/api/cli/auth-code-redeem", body, &env); err != nil {
		return nil, err
	}
	if !env.Success {
		return nil, &ErrCLIAuthCodeInvalid{Message: env.Message}
	}
	if env.Data.Status != "authorized" || env.Data.AccessToken == "" {
		return nil, fmt.Errorf("auth-code-redeem: unexpected status %q", env.Data.Status)
	}
	return &DeviceAuthPollResult{
		State:       PollAuthorized,
		AccessToken: env.Data.AccessToken,
		UserID:      env.Data.UserID,
		Username:    env.Data.Username,
	}, nil
}

// RevokePresentedDeviceToken revokes the device token the client was constructed with (possession-based, RFC 7009 style) via POST /api/device-token/revoke. The gateway answers success for unknown, already-revoked and non-device bearers alike, so a retry after a lost response is safe; only a device (`eadt_`) bearer is ever revoked. Callers signing out should treat any error as best-effort.
func (c *Client) RevokePresentedDeviceToken(ctx context.Context) error {
	var env struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}
	if err := c.do(ctx, "POST", "/api/device-token/revoke", nil, &env); err != nil {
		return err
	}
	if !env.Success {
		return &EnvelopeError{Message: env.Message}
	}
	return nil
}
