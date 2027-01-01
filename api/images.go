package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"strconv"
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
	// Watermark is nil to keep the provider's default. Providers that label their output (Seedream) read an explicit false as "do not".
	Watermark *bool `json:"watermark,omitempty"`
}

// ImageReference is one input picture of an image edit. Name only labels the uploaded part; the gateway sniffs the type from Data.
type ImageReference struct {
	Name string
	Data []byte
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
	return c.postImages(ctx, "/v1/images/generations", "application/json", buf)
}

// EditImages posts prompt and references to /v1/images/edits as multipart/form-data, the one shape every edit-capable channel accepts. References keep their order, because a provider may treat the first one as the base picture. It fails without a reference: a provider that got none would quietly bill a plain text-to-image result.
func (c *Client) EditImages(ctx context.Context, req ImageGenerationRequest, references []ImageReference) ([]GeneratedImage, error) {
	if len(references) == 0 {
		return nil, fmt.Errorf("an image edit needs at least one reference image")
	}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	fields := [][2]string{{"model", req.Model}, {"prompt", req.Prompt}, {"size", req.Size}, {"quality", req.Quality}}
	if req.N > 0 {
		fields = append(fields, [2]string{"n", strconv.Itoa(req.N)})
	}
	if req.Watermark != nil {
		fields = append(fields, [2]string{"watermark", strconv.FormatBool(*req.Watermark)})
	}
	for _, field := range fields {
		if field[1] == "" {
			continue
		}
		if err := form.WriteField(field[0], field[1]); err != nil {
			return nil, fmt.Errorf("build form: %w", err)
		}
	}
	name := "image"
	if len(references) > 1 {
		name = "image[]"
	}
	for _, reference := range references {
		header := textproto.MIMEHeader{}
		header.Set("Content-Disposition", multipart.FileContentDisposition(name, reference.Name))
		header.Set("Content-Type", http.DetectContentType(reference.Data))
		part, err := form.CreatePart(header)
		if err != nil {
			return nil, fmt.Errorf("build form: %w", err)
		}
		if _, err := part.Write(reference.Data); err != nil {
			return nil, fmt.Errorf("build form: %w", err)
		}
	}
	if err := form.Close(); err != nil {
		return nil, fmt.Errorf("build form: %w", err)
	}
	return c.postImages(ctx, "/v1/images/edits", form.FormDataContentType(), body.Bytes())
}

func (c *Client) postImages(ctx context.Context, path, contentType string, body []byte) ([]GeneratedImage, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", contentType)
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
