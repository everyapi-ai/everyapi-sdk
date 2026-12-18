package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/everyapi-ai/everyapi-sdk/config"
)

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

// TestPollUntilDone_HappyPath: pending → pending → authorized. The poller must keep looping past pendings and stop on the authorized reply, returning the token. We exercise the loop with a 1-second initial interval so the test finishes in under 5 seconds.
func TestPollUntilDone_HappyPath(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		if n < 3 {
			w.Write([]byte(`{"success":true,"data":{"status":"pending"}}`))
			return
		}
		w.Write([]byte(`{"success":true,"data":{"status":"authorized","access_token":"tok-xyz","user_id":42,"username":"alice"}}`))
	}))
	defer srv.Close()
	c := New(srv.URL, "")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := c.PollUntilDone(ctx, "dev-code", 1)
	if err != nil {
		t.Fatal(err)
	}
	if res.AccessToken != "tok-xyz" || res.UserID != 42 || res.Username != "alice" {
		t.Errorf("unexpected result %+v", res)
	}
	if atomic.LoadInt32(&calls) != 3 {
		t.Errorf("expected 3 polls, got %d", calls)
	}
}

// TestPollUntilDone_Expired: server returns "expired" → poller surfaces ErrDeviceAuthExpired (the cmd layer renders it as a "took too long" message).
func TestPollUntilDone_Expired(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"success":true,"data":{"status":"expired"}}`))
	}))
	defer srv.Close()
	c := New(srv.URL, "")

	_, err := c.PollUntilDone(context.Background(), "dev-code", 1)
	if !errors.Is(err, ErrDeviceAuthExpired) {
		t.Fatalf("want ErrDeviceAuthExpired, got %v", err)
	}
}

// TestPollUntilDone_Denied: server returns "denied" → poller surfaces ErrDeviceAuthDenied.
func TestPollUntilDone_Denied(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"success":true,"data":{"status":"denied"}}`))
	}))
	defer srv.Close()
	c := New(srv.URL, "")

	_, err := c.PollUntilDone(context.Background(), "dev-code", 1)
	if !errors.Is(err, ErrDeviceAuthDenied) {
		t.Fatalf("want ErrDeviceAuthDenied, got %v", err)
	}
}

func TestDeviceAuthPoll_MapsForbiddenRegionRefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"success":false,"message":"Access from mainland China IP addresses is not currently supported"}`)
	}))
	defer srv.Close()

	_, err := New(srv.URL, "").DeviceAuthPoll(context.Background(), "dev-code")
	if !errors.Is(err, ErrDeviceAuthRegionBlocked) {
		t.Fatalf("want ErrDeviceAuthRegionBlocked, got %v", err)
	}
}

func TestPollUntilDone_RegionRefusalIsNotRetriedAsExpired(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"success":false,"message":"Access from mainland China IP addresses is not currently supported"}`)
			return
		}
		// Older gateways delete the grant on refusal. A retry hides the actual
		// error behind an expiry even though browser approval just succeeded.
		_, _ = io.WriteString(w, `{"success":true,"data":{"status":"expired"}}`)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := New(srv.URL, "").PollUntilDone(ctx, "dev-code", 1)
	if !errors.Is(err, ErrDeviceAuthRegionBlocked) {
		t.Fatalf("want ErrDeviceAuthRegionBlocked, got %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("region refusal must be terminal; got %d polls", got)
	}
}

// TestPollUntilDone_SlowDown verifies the interval-bump path. The server returns slow_down once, then authorized. We don't measure wall-clock interval growth (flaky); we just confirm the loop terminates on the authorized reply after the slow_down step.
func TestPollUntilDone_SlowDown(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			w.Write([]byte(`{"success":true,"data":{"status":"slow_down"}}`))
			return
		}
		w.Write([]byte(`{"success":true,"data":{"status":"authorized","access_token":"t","user_id":1,"username":"u"}}`))
	}))
	defer srv.Close()
	c := New(srv.URL, "")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := c.PollUntilDone(ctx, "dev-code", 1)
	if err != nil {
		t.Fatal(err)
	}
	if res.AccessToken != "t" {
		t.Errorf("token = %q", res.AccessToken)
	}
}

// TestDeviceAuthStart_HappyPath: confirm the start response shape is decoded correctly (device_code, user_code, verification_uri, interval all surface through). Guards against future renames.
func TestDeviceAuthStart_HappyPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"data": map[string]any{
				"device_code":      "dev-abc",
				"user_code":        "USER-CODE",
				"verification_uri": "https://everyapi.ai/cli/auth",
				"expires_in":       600,
				"interval":         5,
			},
		})
	}))
	defer srv.Close()
	c := New(srv.URL, "")

	res, err := c.DeviceAuthStart(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.DeviceCode != "dev-abc" {
		t.Errorf("DeviceCode = %q", res.DeviceCode)
	}
	if res.UserCode != "USER-CODE" {
		t.Errorf("UserCode = %q", res.UserCode)
	}
	if res.VerificationURI != "https://everyapi.ai/cli/auth" {
		t.Errorf("VerificationURI = %q", res.VerificationURI)
	}
	if res.ExpiresIn != 600 {
		t.Errorf("ExpiresIn = %d", res.ExpiresIn)
	}
	if res.Interval != 5 {
		t.Errorf("Interval = %d", res.Interval)
	}
}

// TestDeviceAuthStartForClient_SendsExactBody pins the wire contract an opted-in client sends: scope "full", the client name and the device name, and nothing else.
func TestDeviceAuthStartForClient_SendsExactBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/cli/device-auth-start" || r.Method != http.MethodPost {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		raw, _ := io.ReadAll(r.Body)
		if got, want := string(raw), `{"scope":"full","client":"cli","device_name":"devbox"}`; got != want {
			t.Errorf("body = %s, want %s", got, want)
		}
		if r.Header.Get("Authorization") != "" {
			t.Errorf("start must be unauthenticated, got Authorization %q", r.Header.Get("Authorization"))
		}
		w.Write([]byte(`{"success":true,"data":{"device_code":"dev-abc","user_code":"USER-CODE","verification_uri":"https://app.everyapi.ai/cli/auth","expires_in":600,"interval":5}}`))
	}))
	defer srv.Close()

	res, err := New(srv.URL, "").DeviceAuthStartForClient(context.Background(), DeviceClient{Name: "cli", DeviceName: "devbox"})
	if err != nil {
		t.Fatal(err)
	}
	if res.DeviceCode != "dev-abc" || res.UserCode != "USER-CODE" || res.Interval != 5 || res.ExpiresIn != 600 {
		t.Errorf("unexpected result %+v", res)
	}
}

// TestDeviceAuthStartForClient_RejectionIsTyped pins that a gateway refusing the client with its `cli.invalid_scope` message, in any locale, surfaces as *ErrDeviceAuthStartRejected so callers can fall back to the legacy start.
func TestDeviceAuthStartForClient_RejectionIsTyped(t *testing.T) {
	for _, msg := range []string{"Invalid token scope", "无效的令牌作用域", "無効なトークンスコープ"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"success":false,"message":"`+msg+`"}`)
		}))
		_, err := New(srv.URL, "").DeviceAuthStartForClient(context.Background(), DeviceClient{Name: "cli"})
		srv.Close()
		var rejected *ErrDeviceAuthStartRejected
		if !errors.As(err, &rejected) || rejected.Message != msg {
			t.Fatalf("%q: expected ErrDeviceAuthStartRejected, got %v", msg, err)
		}
	}
}

// TestDeviceAuthStartForClient_OtherFailureIsNotARejection pins that a success:false envelope other than the scope refusal (a state-store or mint failure on a gateway that does support the client) is a plain error, so the caller does not silently downgrade the login to the shared AccessToken.
func TestDeviceAuthStartForClient_OtherFailureIsNotARejection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"success":false,"message":"Internal store error"}`)
	}))
	defer srv.Close()

	_, err := New(srv.URL, "").DeviceAuthStartForClient(context.Background(), DeviceClient{Name: "cli"})
	if err == nil {
		t.Fatal("expected an error")
	}
	var rejected *ErrDeviceAuthStartRejected
	if errors.As(err, &rejected) {
		t.Fatalf("a non-scope failure must not look like a client rejection: %v", err)
	}
}

// TestDeviceAuthStartForClient_OldGatewayReturnsAPIError pins that a gateway without the endpoint stays an *APIError (404), not a rejection, so the caller's OAuth2 fallback still triggers.
func TestDeviceAuthStartForClient_OldGatewayReturnsAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	_, err := New(srv.URL, "").DeviceAuthStartForClient(context.Background(), DeviceClient{Name: "cli"})
	var ae *APIError
	if !errors.As(err, &ae) || ae.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 APIError, got %v", err)
	}
	var rejected *ErrDeviceAuthStartRejected
	if errors.As(err, &rejected) {
		t.Fatalf("a 404 must not look like a client rejection: %v", err)
	}
}

// TestDeviceAuthStart_LegacySendsEmptyBody pins that the legacy start stays byte-identical: no body and no Content-Type, so the gateway keeps the AccessToken path.
func TestDeviceAuthStart_LegacySendsEmptyBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if len(raw) != 0 {
			t.Errorf("legacy start must send no body, got %q", raw)
		}
		if ct := r.Header.Get("Content-Type"); ct != "" {
			t.Errorf("legacy start must send no Content-Type, got %q", ct)
		}
		w.Write([]byte(`{"success":true,"data":{"device_code":"dev-abc","user_code":"USER-CODE","verification_uri":"u","expires_in":600,"interval":5}}`))
	}))
	defer srv.Close()

	if _, err := New(srv.URL, "").DeviceAuthStart(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestClient_RetriesChinaGatewayOnDNSNotFound(t *testing.T) {
	var hosts []string
	c := New(config.ChinaAPIBase, "")
	c.hc.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		hosts = append(hosts, r.URL.Host)
		if r.URL.Host == "api-cn.everyapi.ai" {
			return nil, &net.DNSError{Name: r.URL.Host, IsNotFound: true}
		}
		if r.URL.Host != "api.everyapi.ai" {
			t.Fatalf("request host = %q, want China gateway then global fallback", r.URL.Host)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body: io.NopCloser(strings.NewReader(`{"success":true,"data":{
				"device_code":"dev-abc","user_code":"USER-CODE",
				"verification_uri":"https://everyapi.ai/cli/auth","expires_in":600,"interval":5
			}}`)),
		}, nil
	})

	res, err := c.DeviceAuthStart(context.Background())
	if err != nil {
		t.Fatalf("DeviceAuthStart: %v", err)
	}
	if res.DeviceCode != "dev-abc" {
		t.Errorf("DeviceCode = %q, want dev-abc", res.DeviceCode)
	}
	if got, want := strings.Join(hosts, ","), "api-cn.everyapi.ai,api.everyapi.ai"; got != want {
		t.Errorf("request hosts = %q, want %q", got, want)
	}
}

// TestClient_ServerError surfaces an APIError when the server says success=false. The cmd layer relies on this so a server-side "bad request" doesn't appear as a generic "couldn't decode response".
func TestClient_ServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"success":false,"message":"bad code"}`))
	}))
	defer srv.Close()
	c := New(srv.URL, "")

	_, err := c.DeviceAuthStart(context.Background())
	if err == nil {
		t.Fatal("want error")
	}
	var ae *APIError
	if !errors.As(err, &ae) {
		t.Fatalf("want APIError, got %T: %v", err, err)
	}
	if ae.StatusCode != 400 {
		t.Errorf("StatusCode = %d", ae.StatusCode)
	}
	if ae.Message != "bad code" {
		t.Errorf("Message = %q", ae.Message)
	}
}

// TestPollUntilDone_TransientRetry covers the "wifi blip" path: the first two poll attempts fail at the transport layer (server hung up on the TCP connection without sending a response), the third succeeds with authorized. Without the retry budget the user would see `everyapi login` die mid-flow; with it, the flow completes.
func TestPollUntilDone_TransientRetry(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n <= 2 {
			// Close the underlying connection without sending a reply — http.Client surfaces this as a non-API transport error, which the retry budget should absorb.
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("ResponseWriter does not support hijack")
			}
			conn, _, _ := hj.Hijack()
			conn.Close()
			return
		}
		w.Write([]byte(`{"success":true,"data":{"status":"authorized","access_token":"t","user_id":1,"username":"u"}}`))
	}))
	defer srv.Close()
	c := New(srv.URL, "")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := c.PollUntilDone(ctx, "dev-code", 1)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if res.AccessToken != "t" {
		t.Errorf("token = %q", res.AccessToken)
	}
	if atomic.LoadInt32(&calls) != 3 {
		t.Errorf("expected 3 poll attempts, got %d", calls)
	}
}

// TestPollUntilDone_TransientBudgetExhausted: when transient errors outlast the retry budget, the final transport error propagates rather than retrying forever.
func TestPollUntilDone_TransientBudgetExhausted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("ResponseWriter does not support hijack")
		}
		conn, _, _ := hj.Hijack()
		conn.Close()
	}))
	defer srv.Close()
	c := New(srv.URL, "")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, err := c.PollUntilDone(ctx, "dev-code", 1)
	if err == nil {
		t.Fatal("want error after transient budget exhausted")
	}
	// Must NOT be one of the protocol sentinels — those signal a terminal server response.
	if errors.Is(err, ErrDeviceAuthExpired) || errors.Is(err, ErrDeviceAuthDenied) {
		t.Errorf("unexpected sentinel error: %v", err)
	}
}
