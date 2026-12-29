package cli

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/nishitjha/tailfail/internal/store"
	"github.com/spf13/cobra"
)

var (
	inviteDBPath string
	inviteURL    string
)

var inviteCmd = &cobra.Command{
	Use:   "invite <name>",
	Short: "create or replace a client token",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]
		if strings.TrimSpace(name) == "" {
			return errors.New("client name cannot be empty")
		}

		token := make([]byte, 32)
		if _, err := rand.Read(token); err != nil {
			return err
		}
		tokenText := base64.RawURLEncoding.EncodeToString(token)
		tokenHash := sha256.Sum256(token)

		devices, err := store.Open(inviteDBPath)
		if err != nil {
			return err
		}
		defer devices.Close()
		if err := devices.SetClientToken(name, hex.EncodeToString(tokenHash[:])); err != nil {
			return err
		}

		payload, err := json.Marshal(struct {
			APIURL string `json:"api_url"`
			Token  string `json:"token"`
		}{APIURL: inviteURL, Token: tokenText})
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "tailfail-login-v1.%s\n", base64.RawURLEncoding.EncodeToString(payload))
		return err
	},
}

func init() {
	inviteCmd.Flags().StringVar(&inviteDBPath, "db", "tailfail.db", "database file")
	inviteCmd.Flags().StringVar(&inviteURL, "url", "", "coordinator URL")
	_ = inviteCmd.MarkFlagRequired("url")
	rootCmd.AddCommand(inviteCmd)
}
