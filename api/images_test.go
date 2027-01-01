package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGenerateImagesSendsRelayRequest(t *testing.T) {
	var got ImageGenerationRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/images/generations" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		if auth := r.Header.Get("Authorization"); auth != "Bearer sk-relay" {
			t.Errorf("Authorization = %q", auth)
		}
		if r.Header.Get("EveryAPI-User-Id") != "" {
			t.Error("relay call must not send the dashboard user id header")
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(`{"created":1,"data":[{"b64_json":"aGVsbG8="},{"url":"https://img.example/2.png","revised_prompt":"a fox"}]}`))
	}))
	defer srv.Close()

	images, err := New(srv.URL, "sk-relay").GenerateImages(context.Background(), ImageGenerationRequest{Model: "gpt-image-2", Prompt: "a fox"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Model != "gpt-image-2" || got.Prompt != "a fox" || got.N != 0 || got.Size != "" {
		t.Errorf("request = %+v", got)
	}
	if len(images) != 2 || images[0].B64JSON != "aGVsbG8=" || images[1].URL != "https://img.example/2.png" || images[1].RevisedPrompt != "a fox" {
		t.Errorf("images = %+v", images)
	}
}

func TestGenerateImagesOmitsUnsetOptionalFields(t *testing.T) {
	var raw map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&raw)
		_, _ = w.Write([]byte(`{"data":[{"url":"https://img.example/1.png"}]}`))
	}))
	defer srv.Close()

	if _, err := New(srv.URL, "k").GenerateImages(context.Background(), ImageGenerationRequest{Model: "m", Prompt: "p"}); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"n", "size", "quality", "watermark"} {
		if _, ok := raw[key]; ok {
			t.Errorf("%s sent although unset: %v", key, raw)
		}
	}
}

func TestGenerateImagesSurfacesRelayErrors(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"openai shape", http.StatusBadRequest, `{"error":{"message":"model not found","type":"invalid_request_error"}}`, "model not found"},
		{"envelope shape", http.StatusServiceUnavailable, `{"success":false,"message":"no available channel"}`, "no available channel"},
		{"plain text", http.StatusBadGateway, `bad gateway`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			_, err := New(srv.URL, "k").GenerateImages(context.Background(), ImageGenerationRequest{Model: "m", Prompt: "p"})
			ae, ok := err.(*APIError)
			if !ok {
				t.Fatalf("err = %T %v", err, err)
			}
			if ae.StatusCode != tc.status || ae.Message != tc.want {
				t.Errorf("APIError = %d %q", ae.StatusCode, ae.Message)
			}
		})
	}
}

func TestGenerateImagesUnauthorizedIsRecognised(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"invalid token"}}`))
	}))
	defer srv.Close()
	_, err := New(srv.URL, "k").GenerateImages(context.Background(), ImageGenerationRequest{Model: "m", Prompt: "p"})
	if !IsUnauthorized(err) {
		t.Fatalf("IsUnauthorized(%v) = false", err)
	}
}

func TestGenerateImagesRejectsEmptyData(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()
	if _, err := New(srv.URL, "k").GenerateImages(context.Background(), ImageGenerationRequest{Model: "m", Prompt: "p"}); err == nil {
		t.Fatal("expected an error for an empty data array")
	}
}

func TestEditImagesUploadsReferencesInOrder(t *testing.T) {
	png, jpeg := []byte("\x89PNG\r\n\x1a\nfirst"), []byte("\xff\xd8\xffsecond")
	off := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/images/edits" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		if auth := r.Header.Get("Authorization"); auth != "Bearer sk-relay" {
			t.Errorf("Authorization = %q", auth)
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Error(err)
			return
		}
		for field, want := range map[string]string{"model": "m", "prompt": "blend", "watermark": "false"} {
			if got := r.PostForm.Get(field); got != want {
				t.Errorf("%s = %q, want %q", field, got, want)
			}
		}
		for _, field := range []string{"n", "size", "quality"} {
			if r.PostForm.Has(field) {
				t.Errorf("%s sent although unset", field)
			}
		}
		files := r.MultipartForm.File["image[]"]
		if len(files) != 2 {
			t.Errorf("got %d references", len(files))
			return
		}
		for i, want := range []struct {
			data []byte
			mime string
		}{{png, "image/png"}, {jpeg, "image/jpeg"}} {
			file, err := files[i].Open()
			if err != nil {
				t.Error(err)
				return
			}
			data, _ := io.ReadAll(file)
			file.Close()
			if string(data) != string(want.data) || files[i].Header.Get("Content-Type") != want.mime {
				t.Errorf("reference %d = %q as %s", i, data, files[i].Header.Get("Content-Type"))
			}
		}
		_, _ = w.Write([]byte(`{"data":[{"b64_json":"aGk="}]}`))
	}))
	defer srv.Close()

	images, err := New(srv.URL, "sk-relay").EditImages(context.Background(), ImageGenerationRequest{Model: "m", Prompt: "blend", Watermark: &off}, []ImageReference{{Name: "a.png", Data: png}, {Name: "b.jpg", Data: jpeg}})
	if err != nil || len(images) != 1 {
		t.Fatalf("images = %+v, err = %v", images, err)
	}
}

func TestEditImagesRefusesToRunWithoutAReference(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("a request was sent")
	}))
	defer srv.Close()
	if _, err := New(srv.URL, "k").EditImages(context.Background(), ImageGenerationRequest{Model: "m", Prompt: "p"}, nil); err == nil {
		t.Fatal("expected an error")
	}
}
