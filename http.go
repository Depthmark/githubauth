package githubauth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

const (
	// maxResponseBytes bounds an answer GitHub sends with the expected
	// status. A token for 500 repositories lists each repository's full
	// object, about 6 KB each.
	maxResponseBytes = 8 << 20

	// maxErrorBytes bounds the error answer read for its message.
	maxErrorBytes = 64 << 10

	// maxQuoted caps a string from GitHub or from a caller that an error
	// repeats, so a long one cannot flood the log that records the error.
	maxQuoted = 300
)

// call sends method path to GitHub with bearer as its credential. It
// returns an *APIError for any status but want, and decodes the answer into
// out unless out is nil.
func (a *App) call(ctx context.Context, op, method, path, bearer string, body []byte, want int, out any) error {
	var reqBody io.Reader
	if body != nil {
		reqBody = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.baseURL+path, reqBody)
	if err != nil {
		return fmt.Errorf("%s: building the request: %w", op, err)
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/vnd.github+json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != want {
		return &APIError{Op: op, StatusCode: resp.StatusCode, Message: errorMessage(resp.Body, bearer)}
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(out); err != nil {
		return fmt.Errorf("%w: %s: decoding the answer: %w", ErrUnexpectedResponse, op, err)
	}
	return nil
}

// errorMessage returns the "message" field of a GitHub error answer, with
// the credential the request carried removed: a proxy or a test double that
// echoes the request must not put it into an error, and so into a log.
func errorMessage(body io.Reader, credential string) string {
	var answer struct {
		Message string `json:"message"`
	}
	if err := json.NewDecoder(io.LimitReader(body, maxErrorBytes)).Decode(&answer); err != nil {
		return ""
	}
	msg := answer.Message
	if credential != "" {
		msg = strings.ReplaceAll(msg, credential, "[redacted]")
	}
	return truncate(msg)
}

// truncate cuts s to maxQuoted bytes, on a rune boundary.
func truncate(s string) string {
	if len(s) <= maxQuoted {
		return s
	}
	return strings.ToValidUTF8(s[:maxQuoted], "") + "..."
}

// quote returns s truncated and quoted, for an error that repeats it.
func quote(s string) string {
	return strconv.Quote(truncate(s))
}
