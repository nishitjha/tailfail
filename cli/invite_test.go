package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nishitjha/tailfail/internal/store"
	"github.com/spf13/cobra"
)

func TestInviteReplacesClientToken(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "tailfail.db")
	first := decodeLogin(t, runInvite(t, dbPath))
	second := decodeLogin(t, runInvite(t, dbPath))
	if first.Token == second.Token {
		t.Fatal("invite generated the same token twice")
	}

	devices, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer devices.Close()
	firstHash, err := tokenHash(first.Token)
	if err != nil {
		t.Fatal(err)
	}
	secondHash, err := tokenHash(second.Token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := devices.ClientIDForToken(firstHash); !errors.Is(err, store.ErrUnknownToken) {
		t.Fatal("replaced token still authenticates")
	}
	if _, err := devices.ClientIDForToken(secondHash); err != nil {
		t.Fatal("new token does not authenticate")
	}
	if first.APIURL != "https://coordinator.example" || second.APIURL != first.APIURL {
		t.Fatal("invite output has an unexpected API URL")
	}
}

func runInvite(t *testing.T, dbPath string) string {
	t.Helper()
	oldDBPath, oldURL := inviteDBPath, inviteURL
	inviteDBPath = dbPath
	inviteURL = "https://coordinator.example"
	t.Cleanup(func() {
		inviteDBPath, inviteURL = oldDBPath, oldURL
	})

	var output bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&output)
	if err := inviteCmd.RunE(cmd, []string{"test-client"}); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(output.String())
}

func decodeLogin(t *testing.T, line string) struct {
	APIURL string `json:"api_url"`
	Token  string `json:"token"`
} {
	t.Helper()
	const prefix = "tailfail-login-v1."
	if !strings.HasPrefix(line, prefix) {
		t.Fatal("invite output has an invalid prefix")
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(line, prefix))
	if err != nil {
		t.Fatal("invite output is not base64url")
	}
	var login struct {
		APIURL string `json:"api_url"`
		Token  string `json:"token"`
	}
	if err := json.Unmarshal(payload, &login); err != nil {
		t.Fatal("invite output is not valid JSON")
	}
	token, err := base64.RawURLEncoding.DecodeString(login.Token)
	if err != nil || len(token) != 32 {
		t.Fatal("invite token is not base64url encoding of 32 bytes")
	}
	return login
}

func tokenHash(tokenText string) (string, error) {
	token, err := base64.RawURLEncoding.DecodeString(tokenText)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(token)
	return hex.EncodeToString(hash[:]), nil
}
