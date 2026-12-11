package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSubmitMidjourneyImagineReturnsTaskID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/mj/submit/imagine" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer sk-relay" {
			t.Errorf("missing relay key")
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["prompt"] != "a fox" {
			t.Errorf("prompt = %q", body["prompt"])
		}
		_, _ = w.Write([]byte(`{"code":1,"description":"提交成功","result":"1765480000123"}`))
	}))
	defer srv.Close()

	id, err := New(srv.URL, "sk-relay").SubmitMidjourneyImagine(context.Background(), "a fox")
	if err != nil || id != "1765480000123" {
		t.Fatalf("id=%q err=%v", id, err)
	}
}

func TestSubmitMidjourneyActionSendsTaskAndCustomID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mj/submit/action" {
			t.Errorf("path = %s", r.URL.Path)
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["taskId"] != "1" || body["customId"] != "MJ::JOB::upsample::2::abc" {
			t.Errorf("body = %v", body)
		}
		_, _ = w.Write([]byte(`{"code":1,"result":"2"}`))
	}))
	defer srv.Close()

	id, err := New(srv.URL, "k").SubmitMidjourneyAction(context.Background(), "1", "MJ::JOB::upsample::2::abc")
	if err != nil || id != "2" {
		t.Fatalf("id=%q err=%v", id, err)
	}
}

func TestSubmitMidjourneyRefusalCarriesDescription(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":24,"description":"可能包含敏感词"}`))
	}))
	defer srv.Close()

	_, err := New(srv.URL, "k").SubmitMidjourneyImagine(context.Background(), "x")
	if err == nil || !strings.Contains(err.Error(), "可能包含敏感词") {
		t.Fatalf("err = %v", err)
	}
}

func TestMidjourneyHTTPErrorReadsBothErrorShapes(t *testing.T) {
	for name, body := range map[string]string{
		"proxy":  `{"code":4,"description":"no channel for mj_imagine","type":"upstream_error"}`,
		"openai": `{"error":{"message":"no channel for mj_imagine","type":"new_api_error"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()

			_, err := New(srv.URL, "k").SubmitMidjourneyImagine(context.Background(), "x")
			apiErr, ok := err.(*APIError)
			if !ok || apiErr.StatusCode != http.StatusServiceUnavailable || apiErr.Message != "no channel for mj_imagine" {
				t.Fatalf("err = %#v", err)
			}
		})
	}
}

// The gateway marshals its task DTO with Go-style tags (customID, imageURL); the decode must not depend on that casing.
func TestMidjourneyTaskDecodesGatewayShape(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/mj/task/42/fetch" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"id":"42","action":"IMAGINE","status":"SUCCESS","progress":"100%","imageURL":"https://img.example/42.png",
			"buttons":[{"customID":"MJ::JOB::upsample::1::h","emoji":"","label":"U1"},{"customID":"MJ::JOB::reroll::0::h::SOLO","emoji":"🔄","label":null}]}`))
	}))
	defer srv.Close()

	task, err := New(srv.URL, "k").MidjourneyTask(context.Background(), "42")
	if err != nil {
		t.Fatal(err)
	}
	if !task.Done() || task.ImageURL != "https://img.example/42.png" || len(task.Buttons) != 2 {
		t.Fatalf("task = %+v", task)
	}
	if task.Buttons[0].CustomID != "MJ::JOB::upsample::1::h" || task.Buttons[1].Emoji != "🔄" || task.Buttons[1].Label != "" {
		t.Fatalf("buttons = %+v", task.Buttons)
	}
}

func TestMidjourneyTaskNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":4,"description":"task_no_found"}`))
	}))
	defer srv.Close()

	if _, err := New(srv.URL, "k").MidjourneyTask(context.Background(), "nope"); err == nil || !strings.Contains(err.Error(), "task_no_found") {
		t.Fatalf("err = %v", err)
	}
}
