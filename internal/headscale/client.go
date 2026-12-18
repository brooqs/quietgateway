package headscale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	maxBody   = 4 << 20
	errorBody = 4 << 10
)

// Client talks to the Headscale REST API (/api/v1) using a Bearer API key.
type Client struct {
	BaseURL string
	APIKey  string
	HTTP    *http.Client
}

// NewClient returns a client with a bounded request timeout.
func NewClient(baseURL, apiKey string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		APIKey:  apiKey,
		HTTP:    &http.Client{Timeout: 15 * time.Second},
	}
}

func (c *Client) request(ctx context.Context, method, path string, body []byte, headers map[string]string) ([]byte, string, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, rdr)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for key, value := range headers {
		if value != "" {
			req.Header.Set(key, value)
		}
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("headscale API request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, errorBody))
		return nil, "", &UpstreamError{
			Status: resp.StatusCode,
			Body:   strings.TrimSpace(string(raw)),
			Method: method,
			Path:   path,
		}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, "", fmt.Errorf("read headscale response: %w", err)
	}
	return raw, resp.Header.Get("ETag"), nil
}

func (c *Client) getJSON(ctx context.Context, path string, out any) error {
	raw, _, err := c.request(ctx, http.MethodGet, path, nil, nil)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

func (c *Client) sendJSON(ctx context.Context, method, path string, payload any, out any) error {
	var body []byte
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = encoded
	}
	raw, _, err := c.request(ctx, method, path, body, nil)
	if err != nil {
		return err
	}
	if out == nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

// Check verifies connectivity and API key validity.
func (c *Client) Check(ctx context.Context) (VersionInfo, error) {
	var version VersionInfo
	if err := c.getJSON(ctx, "/version", &version); err != nil {
		return VersionInfo{}, err
	}
	// The user list requires a valid API key (unlike /version).
	if _, err := c.ListUsers(ctx); err != nil {
		return VersionInfo{}, err
	}
	return version, nil
}

// Version returns the Headscale build information.
func (c *Client) Version(ctx context.Context) (VersionInfo, error) {
	var version VersionInfo
	if err := c.getJSON(ctx, "/version", &version); err != nil {
		return VersionInfo{}, err
	}
	return version, nil
}

// ListUsers returns all Headscale accounts.
func (c *Client) ListUsers(ctx context.Context) ([]User, error) {
	var envelope struct {
		Users []User `json:"users"`
	}
	if err := c.getJSON(ctx, "/api/v1/user", &envelope); err != nil {
		return nil, err
	}
	if envelope.Users == nil {
		envelope.Users = []User{}
	}
	return envelope.Users, nil
}

// CreateUser creates a Headscale account.
func (c *Client) CreateUser(ctx context.Context, name string) (User, error) {
	raw, _, err := c.request(ctx, http.MethodPost, "/api/v1/user", mustJSON(map[string]string{"name": name}), nil)
	if err != nil {
		return User{}, err
	}
	var envelope struct {
		User *User `json:"user"`
	}
	if err := json.Unmarshal(raw, &envelope); err == nil && envelope.User != nil {
		return *envelope.User, nil
	}
	var user User
	if err := json.Unmarshal(raw, &user); err != nil {
		return User{}, fmt.Errorf("decode create user response: %w", err)
	}
	return user, nil
}

// resolveUserID maps a Headscale user name to its numeric id; a numeric
// string is accepted as an id directly.
func (c *Client) resolveUserID(ctx context.Context, name string) (string, error) {
	users, err := c.ListUsers(ctx)
	if err != nil {
		return "", err
	}
	for _, user := range users {
		if user.Name == name {
			return user.ID, nil
		}
	}
	for _, user := range users {
		if user.ID == name {
			return user.ID, nil
		}
	}
	return "", &UpstreamError{Status: http.StatusNotFound, Method: http.MethodGet, Path: "/api/v1/user", Body: fmt.Sprintf("headscale user %q not found", name)}
}

// RenameUser renames a Headscale account. Live Headscale expects the
// numeric id and the new name in the path.
func (c *Client) RenameUser(ctx context.Context, oldName, newName string) error {
	id, err := c.resolveUserID(ctx, oldName)
	if err != nil {
		return err
	}
	path := "/api/v1/user/" + url.PathEscape(id) + "/rename/" + url.PathEscape(newName)
	return c.sendJSON(ctx, http.MethodPost, path, nil, nil)
}

// DeleteUser removes a Headscale account by numeric id.
func (c *Client) DeleteUser(ctx context.Context, name string) error {
	id, err := c.resolveUserID(ctx, name)
	if err != nil {
		return err
	}
	return c.sendJSON(ctx, http.MethodDelete, "/api/v1/user/"+url.PathEscape(id), nil, nil)
}

// ListNodes returns all nodes registered with Headscale.
func (c *Client) ListNodes(ctx context.Context) ([]Node, error) {
	var envelope struct {
		Nodes []Node `json:"nodes"`
	}
	if err := c.getJSON(ctx, "/api/v1/node", &envelope); err != nil {
		return nil, err
	}
	if envelope.Nodes == nil {
		envelope.Nodes = []Node{}
	}
	return envelope.Nodes, nil
}

// GetNode returns one node, unwrapping the {"node": ...} envelope.
func (c *Client) GetNode(ctx context.Context, id string) (Node, error) {
	raw, _, err := c.request(ctx, http.MethodGet, "/api/v1/node/"+url.PathEscape(id), nil, nil)
	if err != nil {
		return Node{}, err
	}
	var envelope struct {
		Node Node `json:"node"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return Node{}, fmt.Errorf("decode node %s: %w", id, err)
	}
	if envelope.Node.ID != "" {
		return envelope.Node, nil
	}
	var bare Node
	if err := json.Unmarshal(raw, &bare); err == nil && bare.ID != "" {
		return bare, nil
	}
	return Node{}, fmt.Errorf("decode node %s: empty response", id)
}

// RenameNode changes a node's given name.
func (c *Client) RenameNode(ctx context.Context, id, name string) error {
	path := "/api/v1/node/" + url.PathEscape(id) + "/rename"
	return c.sendJSON(ctx, http.MethodPost, path, map[string]string{"name": name}, nil)
}

// DeleteNode removes a node from the mesh.
func (c *Client) DeleteNode(ctx context.Context, id string) error {
	return c.sendJSON(ctx, http.MethodDelete, "/api/v1/node/"+url.PathEscape(id), nil, nil)
}

// ApproveRoutes sets the approved subnet routes for a node.
func (c *Client) ApproveRoutes(ctx context.Context, id string, routes []string) (Node, error) {
	path := "/api/v1/node/" + url.PathEscape(id) + "/approve_routes"
	var envelope struct {
		Node Node `json:"node"`
	}
	if err := c.sendJSON(ctx, http.MethodPost, path, map[string][]string{"routes": routes}, &envelope); err != nil {
		return Node{}, err
	}
	return envelope.Node, nil
}

// ListPreAuthKeys returns the preauth keys of a user.
func (c *Client) ListPreAuthKeys(ctx context.Context, user string) ([]PreAuthKey, error) {
	var envelope struct {
		PreAuthKeys []PreAuthKey `json:"preAuthKeys"`
	}
	path := "/api/v1/preauthkey?user=" + url.QueryEscape(user)
	if err := c.getJSON(ctx, path, &envelope); err != nil {
		return nil, err
	}
	if envelope.PreAuthKeys == nil {
		envelope.PreAuthKeys = []PreAuthKey{}
	}
	return envelope.PreAuthKeys, nil
}

// CreatePreAuthKey mints a preauth key valid for lifetime. Headscale v0.29
// expects the numeric user id and an RFC3339 expiration timestamp (the API
// returns 400 for a user name or a seconds counter).
func (c *Client) CreatePreAuthKey(ctx context.Context, user string, reusable, ephemeral bool, lifetime time.Duration) (PreAuthKey, error) {
	if lifetime < time.Second {
		lifetime = time.Hour
	}
	users, err := c.ListUsers(ctx)
	if err != nil {
		return PreAuthKey{}, err
	}
	var userID uint64
	for _, candidate := range users {
		if candidate.Name == user {
			parsed, parseErr := strconv.ParseUint(candidate.ID, 10, 64)
			if parseErr != nil {
				return PreAuthKey{}, fmt.Errorf("headscale user %q has invalid id %q", user, candidate.ID)
			}
			userID = parsed
			break
		}
	}
	if userID == 0 {
		return PreAuthKey{}, &UpstreamError{Status: http.StatusNotFound, Method: http.MethodPost, Path: "/api/v1/preauthkey", Body: fmt.Sprintf("headscale user %q not found", user)}
	}
	body := map[string]any{
		"user":       userID,
		"reusable":   reusable,
		"ephemeral":  ephemeral,
		"expiration": time.Now().UTC().Add(lifetime).Format(time.RFC3339),
	}
	raw, _, err := c.request(ctx, http.MethodPost, "/api/v1/preauthkey", mustJSON(body), nil)
	if err != nil {
		return PreAuthKey{}, err
	}
	var envelope struct {
		PreAuthKey *PreAuthKey `json:"preAuthKey"`
	}
	key := &PreAuthKey{}
	if err := json.Unmarshal(raw, &envelope); err == nil && envelope.PreAuthKey != nil {
		key = envelope.PreAuthKey
	} else if err := json.Unmarshal(raw, key); err != nil {
		return PreAuthKey{}, fmt.Errorf("decode preauthkey create response: %w", err)
	}
	if key.Key == "" {
		return PreAuthKey{}, errors.New("headscale returned an empty preauth key")
	}
	return *key, nil
}

// ExpirePreAuthKey revokes a preauth key immediately.
func (c *Client) ExpirePreAuthKey(ctx context.Context, id string) error {
	return c.sendJSON(ctx, http.MethodPost, "/api/v1/preauthkey/expire", map[string]string{"id": id}, nil)
}

func mustJSON(value any) []byte {
	raw, _ := json.Marshal(value)
	return raw
}

const policyPath = "/api/v1/policy"

type policyDocument struct {
	Policy    string `json:"policy"`
	UpdatedAt string `json:"updatedAt"`
}

// GetPolicy fetches the ACL policy HuJSON document and its ETag.
func (c *Client) GetPolicy(ctx context.Context) (policyDocument, string, error) {
	raw, etag, err := c.request(ctx, http.MethodGet, policyPath, nil, nil)
	if err != nil {
		return policyDocument{}, "", err
	}
	var document policyDocument
	if err := json.Unmarshal(raw, &document); err != nil {
		return policyDocument{}, "", fmt.Errorf("decode policy: %w", err)
	}
	return document, etag, nil
}

// PutPolicy writes the ACL policy HuJSON document, guarded by If-Match when
// an ETag is available.
func (c *Client) PutPolicy(ctx context.Context, policy, etag string) error {
	payload, err := json.Marshal(map[string]string{"policy": policy})
	if err != nil {
		return err
	}
	headers := map[string]string{}
	if etag != "" {
		headers["If-Match"] = etag
	}
	_, _, err = c.request(ctx, http.MethodPut, policyPath, payload, headers)
	return err
}
