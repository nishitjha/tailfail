package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/nishitjha/tailfail/internal/store"
)

func TestHealthz(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()

	Handler(nil).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if rec.Body.String() != "ok" {
		t.Fatalf("body = %q, want %q", rec.Body.String(), "ok")
	}
}

func TestDeviceEndpointsRequireValidToken(t *testing.T) {
	handler, _, token := testHandler(t)
	body := fmt.Sprintf(`{"name":"laptop","public_key":%q}`, encodedKey(1))

	if rec := requestWithToken(handler, http.MethodPost, "/v1/devices", body, token); rec.Code != http.StatusCreated {
		t.Fatalf("registration status = %d, want %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
	if rec := requestWithToken(handler, http.MethodGet, "/v1/devices", "", token); rec.Code != http.StatusOK {
		t.Fatalf("list status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}

	wrongToken := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	for _, pathAndMethod := range []struct {
		method string
		path   string
	}{
		{method: http.MethodPost, path: "/v1/devices"},
		{method: http.MethodGet, path: "/v1/devices"},
	} {
		for i, candidate := range []string{"", wrongToken} {
			rec := requestWithToken(handler, pathAndMethod.method, pathAndMethod.path, body, candidate)
			if rec.Code != http.StatusUnauthorized {
				kind := []string{"missing", "unknown"}[i]
				t.Errorf("%s %s with %s token: status = %d, want %d", pathAndMethod.method, pathAndMethod.path, kind, rec.Code, http.StatusUnauthorized)
			}
		}
	}
}

func TestReplacingClientTokenInvalidatesPreviousToken(t *testing.T) {
	handler, devices, oldToken := testHandler(t)
	newToken := setClientToken(t, devices, "test-client", bytes.Repeat([]byte{0x31}, 32))

	if rec := requestWithToken(handler, http.MethodGet, "/v1/devices", "", oldToken); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old token status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	if rec := requestWithToken(handler, http.MethodGet, "/v1/devices", "", newToken); rec.Code != http.StatusOK {
		t.Fatalf("new token status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestRegisterDeviceRejectsBadInputAndDuplicates(t *testing.T) {
	handler, _, token := testHandler(t)
	invalidBodies := []string{
		`{`,
		`{"name":"","public_key":"` + encodedKey(1) + `"}`,
		`{"name":"laptop","public_key":"not-base64"}`,
		`{"name":"laptop","public_key":"` + base64.StdEncoding.EncodeToString([]byte("short")) + `"}`,
	}
	for _, body := range invalidBodies {
		rec := requestWithToken(handler, http.MethodPost, "/v1/devices", body, token)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("body %q: status = %d, want %d", body, rec.Code, http.StatusBadRequest)
		}
	}

	body := fmt.Sprintf(`{"name":"laptop","public_key":%q}`, encodedKey(2))
	if rec := requestWithToken(handler, http.MethodPost, "/v1/devices", body, token); rec.Code != http.StatusCreated {
		t.Fatalf("first registration status = %d, want %d", rec.Code, http.StatusCreated)
	}
	if rec := requestWithToken(handler, http.MethodPost, "/v1/devices", body, token); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate public key status = %d, want %d", rec.Code, http.StatusConflict)
	}
	differentKeyBody := fmt.Sprintf(`{"name":"laptop","public_key":%q}`, encodedKey(3))
	if rec := requestWithToken(handler, http.MethodPost, "/v1/devices", differentKeyBody, token); rec.Code != http.StatusConflict {
		t.Fatalf("second device status = %d, want %d", rec.Code, http.StatusConflict)
	}
}

func TestConcurrentRegistrationsHaveUniqueIPs(t *testing.T) {
	handler, devices, _ := testHandler(t)
	const count = 12
	results := make(chan *httptest.ResponseRecorder, count)
	tokens := make([]string, count)
	for i := range tokens {
		tokens[i] = setClientToken(t, devices, fmt.Sprintf("client-%d", i), bytes.Repeat([]byte{byte(i + 1)}, 32))
	}

	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := fmt.Sprintf(`{"name":"device-%d","public_key":%q}`, i, encodedKey(byte(i+1)))
			results <- requestWithToken(handler, http.MethodPost, "/v1/devices", body, tokens[i])
		}(i)
	}
	wg.Wait()
	close(results)

	seen := make(map[string]bool, count)
	for rec := range results {
		if rec.Code != http.StatusCreated {
			t.Fatalf("registration status = %d, want %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
		}
		var response struct {
			VPNIP string `json:"vpn_ip"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if seen[response.VPNIP] {
			t.Fatalf("duplicate VPN IP %q", response.VPNIP)
		}
		seen[response.VPNIP] = true
	}
	if len(seen) != count {
		t.Fatalf("got %d unique IPs, want %d", len(seen), count)
	}
}

func TestListDevices(t *testing.T) {
	handler, devices, firstToken := testHandler(t)
	secondToken := setClientToken(t, devices, "second-client", bytes.Repeat([]byte{0x22}, 32))
	for i, entry := range []struct {
		name  string
		token string
	}{
		{name: "laptop", token: firstToken},
		{name: "phone", token: secondToken},
	} {
		body := fmt.Sprintf(`{"name":%q,"public_key":%q}`, entry.name, encodedKey(byte(i+1)))
		if rec := requestWithToken(handler, http.MethodPost, "/v1/devices", body, entry.token); rec.Code != http.StatusCreated {
			t.Fatalf("registration status = %d, want %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
		}
	}

	rec := requestWithToken(handler, http.MethodGet, "/v1/devices", "", firstToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var listed []map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 {
		t.Fatalf("got %d devices, want 2", len(listed))
	}
	for _, device := range listed {
		if _, ok := device["token_hash"]; ok {
			t.Fatal("device list exposed token_hash")
		}
		var name string
		if err := json.Unmarshal(device["name"], &name); err != nil {
			t.Fatal(err)
		}
		if name != "laptop" && name != "phone" {
			t.Fatalf("unexpected listed device name %q", name)
		}
	}
}

func testHandler(t *testing.T) (http.Handler, *store.Store, string) {
	t.Helper()
	devices, err := store.Open(t.TempDir() + "/tailfail.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := devices.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	token := setClientToken(t, devices, "test-client", bytes.Repeat([]byte{0xa5}, 32))
	return Handler(devices), devices, token
}

func setClientToken(t *testing.T, devices *store.Store, name string, token []byte) string {
	t.Helper()
	hash := sha256.Sum256(token)
	if err := devices.SetClientToken(name, hex.EncodeToString(hash[:])); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(token)
}

func requestWithToken(handler http.Handler, method, path, body, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func encodedKey(value byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32))
}
