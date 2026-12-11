package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// maxMidjourneyResponseBytes caps a Midjourney submit or fetch answer. Both are small JSON documents; images are fetched separately from the task's image URL.
const maxMidjourneyResponseBytes = 4 << 20

// Midjourney task states as the gateway reports them in MidjourneyTask.Status.
const (
	MidjourneyStatusSuccess = "SUCCESS"
	MidjourneyStatusFailure = "FAILURE"
)

// MidjourneyButton is one button a finished Midjourney job offers (U1–U4, V1–V4, reroll, Vary, Zoom, Pan). CustomID is the Discord component id that SubmitMidjourneyAction replays.
type MidjourneyButton struct {
	CustomID string `json:"customId"`
	Emoji    string `json:"emoji"`
	Label    string `json:"label"`
}

// UnmarshalJSON keeps a button whose emoji or label is not a string (the gateway stores buttons as untyped JSON) instead of failing the whole task decode.
func (b *MidjourneyButton) UnmarshalJSON(data []byte) error {
	var raw struct {
		CustomID any `json:"customId"`
		Emoji    any `json:"emoji"`
		Label    any `json:"label"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	text := func(v any) string {
		s, _ := v.(string)
		return s
	}
	*b = MidjourneyButton{CustomID: text(raw.CustomID), Emoji: text(raw.Emoji), Label: text(raw.Label)}
	return nil
}

// MidjourneyTask is the gateway's view of one Midjourney job, as GET /mj/task/{id}/fetch returns it.
type MidjourneyTask struct {
	ID         string             `json:"id"`
	Action     string             `json:"action"`
	Prompt     string             `json:"prompt"`
	Status     string             `json:"status"`
	Progress   string             `json:"progress"`
	FailReason string             `json:"failReason"`
	ImageURL   string             `json:"imageUrl"`
	Buttons    []MidjourneyButton `json:"buttons"`
}

// Done reports whether the job has stopped changing: it either produced its image or failed.
func (t *MidjourneyTask) Done() bool {
	return t.Status == MidjourneyStatusSuccess || t.Status == MidjourneyStatusFailure
}

// SubmitMidjourneyImagine starts a Midjourney /imagine job through the relay and returns its task id. The job runs asynchronously; poll MidjourneyTask until Done. Like GenerateImages, the client must carry a relay key.
func (c *Client) SubmitMidjourneyImagine(ctx context.Context, prompt string) (string, error) {
	return c.submitMidjourney(ctx, "/mj/submit/imagine", map[string]string{"prompt": prompt})
}

// SubmitMidjourneyAction presses one of a finished job's buttons (upscale, variation, reroll, zoom, pan) and returns the new job's task id. customID is a MidjourneyButton.CustomID from the job identified by taskID.
func (c *Client) SubmitMidjourneyAction(ctx context.Context, taskID, customID string) (string, error) {
	return c.submitMidjourney(ctx, "/mj/submit/action", map[string]string{"taskId": taskID, "customId": customID})
}

// MidjourneyTask fetches the current state of a Midjourney job.
func (c *Client) MidjourneyTask(ctx context.Context, taskID string) (*MidjourneyTask, error) {
	data, err := c.midjourneyDo(ctx, http.MethodGet, "/mj/task/"+url.PathEscape(taskID)+"/fetch", nil)
	if err != nil {
		return nil, err
	}
	// A task the caller does not own (or that does not exist) comes back as a 200 submit-style envelope with code 4, not as a task.
	var envelope struct {
		Code        *int   `json:"code"`
		Description string `json:"description"`
	}
	if json.Unmarshal(data, &envelope) == nil && envelope.Code != nil && *envelope.Code != 1 {
		return nil, midjourneyCodeError(*envelope.Code, envelope.Description)
	}
	var task MidjourneyTask
	if err := json.Unmarshal(data, &task); err != nil {
		return nil, fmt.Errorf("decode task: %w", err)
	}
	if task.ID == "" {
		task.ID = taskID
	}
	return &task, nil
}

func (c *Client) submitMidjourney(ctx context.Context, path string, body any) (string, error) {
	data, err := c.midjourneyDo(ctx, http.MethodPost, path, body)
	if err != nil {
		return "", err
	}
	var out struct {
		Code        int    `json:"code"`
		Description string `json:"description"`
		Result      string `json:"result"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", fmt.Errorf("decode response: %w", err)
	}
	// The gateway folds midjourney-proxy's 21 (already exists) and 22 (queued) into 1; anything else is a refusal whose description says why.
	if out.Code != 1 || out.Result == "" {
		return "", midjourneyCodeError(out.Code, out.Description)
	}
	return out.Result, nil
}

func (c *Client) midjourneyDo(ctx context.Context, method, path string, body any) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshal request: %w", err)
		}
		reader = bytes.NewReader(buf)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	if body != nil {
		httpReq.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.userAgent != "" {
		httpReq.Header.Set("User-Agent", c.userAgent)
	}
	resp, err := c.doHTTP(httpReq, c.hc)
	if err != nil {
		return nil, fmt.Errorf("http request: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxMidjourneyResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if len(data) > maxMidjourneyResponseBytes {
		return nil, fmt.Errorf("response exceeds %d bytes", maxMidjourneyResponseBytes)
	}
	if resp.StatusCode/100 != 2 {
		msg := relayErrorMessage(data)
		if msg == "" {
			msg = midjourneyDescription(data)
		}
		return nil, &APIError{StatusCode: resp.StatusCode, Body: string(data), Message: msg}
	}
	return data, nil
}

// midjourneyDescription reads the midjourney-proxy error shape, {"code":4,"description":"..."}, which the Midjourney routes answer with instead of the OpenAI one.
func midjourneyDescription(data []byte) string {
	var body struct {
		Description string `json:"description"`
	}
	if json.Unmarshal(data, &body) != nil {
		return ""
	}
	return strings.TrimSpace(body.Description)
}

func midjourneyCodeError(code int, description string) error {
	if description = strings.TrimSpace(description); description != "" {
		return fmt.Errorf("midjourney: %s (code %d)", description, code)
	}
	return fmt.Errorf("midjourney: request refused (code %d)", code)
}
