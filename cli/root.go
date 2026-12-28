package cli

import "github.com/spf13/cobra"

var rootCmd = &cobra.Command{
	Use:   "tailfail",
	Short: "personal Tailscale-style mesh VPN",
}

func Execute() error {
	return rootCmd.Execute()
}
