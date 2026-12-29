package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestClientTokenIsStoredAsHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tailfail.db")
	devices, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	token := bytes.Repeat([]byte{0xa5}, 32)
	tokenText := base64.RawURLEncoding.EncodeToString(token)
	hash := sha256.Sum256(token)
	tokenHash := hex.EncodeToString(hash[:])
	if err := devices.SetClientToken("test-client", tokenHash); err != nil {
		t.Fatal(err)
	}
	var storedHash string
	if err := devices.db.QueryRow("SELECT token_hash FROM clients WHERE name = ?", "test-client").Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash != tokenHash || storedHash == tokenText {
		t.Fatalf("stored token hash = %q, want SHA-256 hash", storedHash)
	}
	if err := devices.Close(); err != nil {
		t.Fatal(err)
	}

	database, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(database, token) || bytes.Contains(database, []byte(tokenText)) {
		t.Fatal("database contains the raw token")
	}
}
