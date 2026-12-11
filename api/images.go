package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// EndpointTypeImageGeneration is the `supported_endpoint_types` tag GET /v1/models puts on a model that answers POST /v1/images/generations.
const EndpointTypeImageGeneration = "image-generation"

// imageRequestTimeout bounds one generation. Image models routinely take 20–90 seconds and a multi-image request longer, so the client's 30-second default would abandon requests the gateway is still serving — and bills for.
const imageRequestTimeout = 5 * time.Minute

// maxImageResponseBytes caps the generation response. Images come back inline as base64 (a single 2048x2048 PNG is several MB, and n can be up to 10), which the general API response cap is not sized for.
const maxImageResponseBytes = 256 << 20

// ImageGenerationRequest is the OpenAI-compatible body of POST /v1/images/generations. Optional fields are omitted when empty so a model that rejects a parameter it does not support (dall-e-3 with n>1, a non-default size) still accepts a bare model + prompt.
type ImageGenerationRequest struct {
	Model   string `json:"model"`
	Prompt  string `json:"prompt"`
	N       int    `json:"n,omitempty"`
	Size    string `json:"size,omitempty"`
	Quality string `json:"quality,omitempty"`
}

// GeneratedImage is one entry of the response's `data`. Providers answer with either a URL or inline base64; exactly one is normally set.
type GeneratedImage struct {
	URL           string `json:"url,omitempty"`
	B64JSON       string `json:"b64_json,omitempty"`
	RevisedPrompt string `json:"revised_prompt,omitempty"`
}

// GenerateImages posts an image generation through the relay. The client must carry a relay key (api.New(base, relayKey)), the same credential any OpenAI-compatible tool sends. A non-2xx answer is returned as *APIError with the gateway's error message, so IsUnauthorized works as it does for every other call.
func (c *Client) GenerateImages(ctx context.Context, req ImageGenerationRequest) ([]GeneratedImage, error) {
	buf, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/v1/images/generations", bytes.NewReader(buf))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.userAgent != "" {
		httpReq.Header.Set("User-Agent", c.userAgent)
	}
	hc := *c.hc
	hc.Timeout = imageRequestTimeout
	resp, err := c.doHTTP(httpReq, &hc)
	if err != nil {
		return nil, fmt.Errorf("http request: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxImageResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if len(data) > maxImageResponseBytes {
		return nil, fmt.Errorf("response exceeds %d bytes", maxImageResponseBytes)
	}
	if resp.StatusCode/100 != 2 {
		return nil, &APIError{StatusCode: resp.StatusCode, Body: string(data), Message: relayErrorMessage(data)}
	}
	var out struct {
		Data []GeneratedImage `json:"data"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	if len(out.Data) == 0 {
		return nil, fmt.Errorf("the gateway returned no images")
	}
	return out.Data, nil
}

// relayErrorMessage pulls the human-readable message out of a relay error body. Relay endpoints answer in the OpenAI shape ({"error":{"message":...}}), not the {success, message} envelope the /api surface uses; both are accepted so a gateway-level rejection (auth, rate limit) still reads cleanly.
func relayErrorMessage(data []byte) string {
	var body struct {
		Error   json.RawMessage `json:"error"`
		Message string          `json:"message"`
	}
	if json.Unmarshal(data, &body) != nil {
		return ""
	}
	var nested struct {
		Message string `json:"message"`
	}
	if len(body.Error) > 0 && json.Unmarshal(body.Error, &nested) == nil && nested.Message != "" {
		return nested.Message
	}
	var plain string
	if len(body.Error) > 0 && json.Unmarshal(body.Error, &plain) == nil && strings.TrimSpace(plain) != "" {
		return plain
	}
	return body.Message
}
