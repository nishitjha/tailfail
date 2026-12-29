package server

import (
	"bytes"
	"encoding/base64"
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

func TestRegisterDevice(t *testing.T) {
	handler := testHandler(t)
	key := encodedKey(1)

	rec := request(handler, http.MethodPost, "/v1/devices", fmt.Sprintf(`{"name":"laptop","public_key":%q}`, key))

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
	var response struct {
		ID        int64  `json:"id"`
		Name      string `json:"name"`
		PublicKey string `json:"public_key"`
		VPNIP     string `json:"vpn_ip"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.ID == 0 || response.Name != "laptop" || response.PublicKey != key || response.VPNIP != "100.64.0.1" {
		t.Fatalf("unexpected registration response: %+v", response)
	}
}

func TestRegisterDeviceRejectsBadInputAndDuplicateKey(t *testing.T) {
	handler := testHandler(t)
	invalidBodies := []string{
		`{`,
		`{"name":"","public_key":"` + encodedKey(1) + `"}`,
		`{"name":"laptop","public_key":"not-base64"}`,
		`{"name":"laptop","public_key":"` + base64.StdEncoding.EncodeToString([]byte("short")) + `"}`,
	}
	for _, body := range invalidBodies {
		rec := request(handler, http.MethodPost, "/v1/devices", body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("body %q: status = %d, want %d", body, rec.Code, http.StatusBadRequest)
		}
	}

	body := fmt.Sprintf(`{"name":"laptop","public_key":%q}`, encodedKey(2))
	if rec := request(handler, http.MethodPost, "/v1/devices", body); rec.Code != http.StatusCreated {
		t.Fatalf("first registration status = %d, want %d", rec.Code, http.StatusCreated)
	}
	if rec := request(handler, http.MethodPost, "/v1/devices", body); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate registration status = %d, want %d", rec.Code, http.StatusConflict)
	}
}

func TestConcurrentRegistrationsHaveUniqueIPs(t *testing.T) {
	handler := testHandler(t)
	const count = 12
	results := make(chan *httptest.ResponseRecorder, count)
	var wg sync.WaitGroup

	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := fmt.Sprintf(`{"name":"device-%d","public_key":%q}`, i, encodedKey(byte(i+1)))
			results <- request(handler, http.MethodPost, "/v1/devices", body)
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
	handler := testHandler(t)
	for i, name := range []string{"laptop", "phone"} {
		body := fmt.Sprintf(`{"name":%q,"public_key":%q}`, name, encodedKey(byte(i+1)))
		if rec := request(handler, http.MethodPost, "/v1/devices", body); rec.Code != http.StatusCreated {
			t.Fatalf("registration status = %d, want %d: %s", rec.Code, http.StatusCreated, rec.Body.String())
		}
	}

	rec := request(handler, http.MethodGet, "/v1/devices", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var devices []map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &devices); err != nil {
		t.Fatal(err)
	}
	if len(devices) != 2 {
		t.Fatalf("got %d devices, want 2", len(devices))
	}
	if _, ok := devices[0]["token_hash"]; ok {
		t.Fatal("device list exposed token_hash")
	}
	for _, device := range devices {
		var name string
		if err := json.Unmarshal(device["name"], &name); err != nil {
			t.Fatal(err)
		}
		if name != "laptop" && name != "phone" {
			t.Fatalf("unexpected listed device name %q", name)
		}
	}
}

func testHandler(t *testing.T) http.Handler {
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
	return Handler(devices)
}

func request(handler http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func encodedKey(value byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32))
}
