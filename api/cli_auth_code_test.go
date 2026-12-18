package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRedeemCLIAuthCode_Authorized(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/cli/auth-code-redeem" || r.Method != http.MethodPost {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["code"] != "WDJB-MJHT-KQ7R-2NXP" {
			t.Errorf("unexpected body %v (%v)", body, err)
		}
		if r.Header.Get("Authorization") != "" {
			t.Errorf("redeem must be unauthenticated, got Authorization %q", r.Header.Get("Authorization"))
		}
		w.Write([]byte(`{"success":true,"data":{"status":"authorized","access_token":"tok-xyz","user_id":42,"username":"alice"}}`))
	}))
	defer srv.Close()

	res, err := New(srv.URL, "").RedeemCLIAuthCode(context.Background(), "WDJB-MJHT-KQ7R-2NXP")
	if err != nil {
		t.Fatal(err)
	}
	if res.State != PollAuthorized || res.AccessToken != "tok-xyz" || res.UserID != 42 || res.Username != "alice" {
		t.Errorf("unexpected result %+v", res)
	}
}

func TestRedeemCLIAuthCodeForClient_SendsClientAndDeviceName(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/cli/auth-code-redeem" || r.Method != http.MethodPost {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		raw, _ := io.ReadAll(r.Body)
		if got, want := string(raw), `{"code":"WDJB-MJHT-KQ7R-2NXP","client":"cli","device_name":"devbox"}`; got != want {
			t.Errorf("body = %s, want %s", got, want)
		}
		if r.Header.Get("Authorization") != "" {
			t.Errorf("redeem must be unauthenticated, got Authorization %q", r.Header.Get("Authorization"))
		}
		w.Write([]byte(`{"success":true,"data":{"status":"authorized","access_token":"eadt_xyz","user_id":42,"username":"alice"}}`))
	}))
	defer srv.Close()

	res, err := New(srv.URL, "").RedeemCLIAuthCodeForClient(context.Background(), "WDJB-MJHT-KQ7R-2NXP", DeviceClient{Name: "cli", DeviceName: "devbox"})
	if err != nil {
		t.Fatal(err)
	}
	if res.State != PollAuthorized || res.AccessToken != "eadt_xyz" || res.UserID != 42 || res.Username != "alice" {
		t.Errorf("unexpected result %+v", res)
	}
}

func TestRedeemCLIAuthCodeForClient_RejectedCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"success":false,"message":"Code not found or expired"}`))
	}))
	defer srv.Close()

	_, err := New(srv.URL, "").RedeemCLIAuthCodeForClient(context.Background(), "WDJB-MJHT-KQ7R-2NXP", DeviceClient{Name: "cli"})
	var invalid *ErrCLIAuthCodeInvalid
	if !errors.As(err, &invalid) || invalid.Message != "Code not found or expired" {
		t.Fatalf("expected ErrCLIAuthCodeInvalid, got %v", err)
	}
}

// TestRevokePresentedDeviceToken_PostsBearer pins the revoke wire contract: POST /api/device-token/revoke carrying the client's own token as the bearer and no body.
func TestRevokePresentedDeviceToken_PostsBearer(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/api/device-token/revoke" || r.Method != http.MethodPost {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer eadt_abc" {
			t.Errorf("Authorization = %q", got)
		}
		raw, _ := io.ReadAll(r.Body)
		if len(raw) != 0 {
			t.Errorf("revoke must send no body, got %q", raw)
		}
		w.Write([]byte(`{"success":true,"data":{"revoked":true}}`))
	}))
	defer srv.Close()

	if err := New(srv.URL, "eadt_abc").RevokePresentedDeviceToken(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d", calls)
	}
}

func TestRevokePresentedDeviceToken_SurfacesFailures(t *testing.T) {
	envelope := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"success":false,"message":"Database error"}`))
	}))
	defer envelope.Close()
	var envErr *EnvelopeError
	if err := New(envelope.URL, "eadt_abc").RevokePresentedDeviceToken(context.Background()); !errors.As(err, &envErr) {
		t.Fatalf("expected EnvelopeError, got %v", err)
	}

	missing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer missing.Close()
	var ae *APIError
	if err := New(missing.URL, "eadt_abc").RevokePresentedDeviceToken(context.Background()); !errors.As(err, &ae) || ae.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 APIError, got %v", err)
	}
}

func TestRedeemCLIAuthCode_RejectedCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"success":false,"message":"Code not found or expired"}`))
	}))
	defer srv.Close()

	_, err := New(srv.URL, "").RedeemCLIAuthCode(context.Background(), "WDJB-MJHT-KQ7R-2NXP")
	var invalid *ErrCLIAuthCodeInvalid
	if !errors.As(err, &invalid) || invalid.Message != "Code not found or expired" {
		t.Fatalf("expected ErrCLIAuthCodeInvalid, got %v", err)
	}
}

func TestRedeemCLIAuthCode_OldGatewayReturnsAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	_, err := New(srv.URL, "").RedeemCLIAuthCode(context.Background(), "WDJB-MJHT-KQ7R-2NXP")
	var ae *APIError
	if !errors.As(err, &ae) || ae.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 APIError, got %v", err)
	}
}
