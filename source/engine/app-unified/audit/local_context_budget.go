package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"
)

// Count the rendered chat prompt on the same local server that performs the
// inference. Keep the requested output allowance and framing margin in the
// context, including when the budget declines a request before generation.
type LocalContextBudget struct {
	PromptTokens int `json:"prompt_tokens"`
	OutputTokens int `json:"output_tokens_reserved"`
	Margin       int `json:"framing_margin"`
	Limit        int `json:"context_tokens"`
}

const localContextMargin = 32

var localContextExceeded = errors.New("MODEL_TOKEN_CONTEXT_LIMIT_NOT_SENT")

func configuredLocalContext() (int, error) {
	value := os.Getenv("AUDIT_LOCAL_CONTEXT_TOKENS")
	if value == "" {
		return 0, nil
	}
	limit, err := strconv.Atoi(value)
	if err != nil || limit < 1024 || limit > 1048576 {
		return 0, fmt.Errorf("INVALID_LOCAL_CONTEXT_TOKENS")
	}
	return limit, nil
}

var localMeter = &http.Client{
	Transport: &http.Transport{MaxIdleConns: 4, MaxIdleConnsPerHost: 4, IdleConnTimeout: 20 * time.Second},
	Timeout:   12 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func localMetadata(ctx context.Context, endpoint *url.URL, route, key string, body []byte, result interface{}) error {
	target := *endpoint
	target.Path = route
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+key)
	response, err := localMeter.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("TOKEN_METADATA_HTTP_%d", response.StatusCode)
	}
	const responseLimit = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(response.Body, responseLimit+1))
	if err != nil || len(raw) > responseLimit {
		return errors.New("TOKEN_METADATA_LIMIT")
	}
	return json.Unmarshal(raw, result)
}

func measureLocalContext(ctx context.Context, c ModelConfig, body []byte, maxOutput int) (*LocalContextBudget, error) {
	if c.LocalContextTokens == 0 {
		return nil, nil
	}
	endpoint, err := url.Parse(c.Endpoint)
	if err != nil || (c.ProviderLabel != "ollama-local" && c.ProviderLabel != "llama-cpp-local") || endpoint.Scheme != "http" ||
		endpoint.Hostname() != "127.0.0.1" || endpoint.Path != "/v1/chat/completions" ||
		endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, errors.New("LOCAL_TOKEN_METADATA_REQUIRES_LOOPBACK")
	}
	var rendered struct {
		Prompt string `json:"prompt"`
	}
	if err := localMetadata(ctx, endpoint, "/apply-template", c.Key, body, &rendered); err != nil || rendered.Prompt == "" {
		return nil, errors.New("LOCAL_CHAT_TEMPLATE_COUNT_UNAVAILABLE")
	}
	var result struct {
		Tokens []int `json:"tokens"`
	}
	input := JSON(map[string]interface{}{"content": rendered.Prompt, "add_special": true, "parse_special": true})
	if err := localMetadata(ctx, endpoint, "/tokenize", c.Key, input, &result); err != nil || len(result.Tokens) == 0 {
		return nil, errors.New("LOCAL_PROMPT_TOKENS_UNAVAILABLE")
	}
	receipt := &LocalContextBudget{len(result.Tokens), maxOutput, localContextMargin, c.LocalContextTokens}
	if receipt.PromptTokens+receipt.OutputTokens+receipt.Margin > receipt.Limit {
		return receipt, localContextExceeded
	}
	return receipt, nil
}
