package cli

import (
	"github.com/nishitjha/tailfail/internal/server"
	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "tailfail",
	Short: "personal Tailscale-style mesh VPN",
}

var (
	serveDBPath        string
	serveListenAddress string
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "start the HTTP server",
	RunE: func(cmd *cobra.Command, args []string) error {
		return server.Serve(serveDBPath, serveListenAddress)
	},
}

func init() {
	serveCmd.Flags().StringVar(&serveDBPath, "db", "tailfail.db", "database file")
	serveCmd.Flags().StringVar(&serveListenAddress, "listen", "127.0.0.1:8080", "address to listen on")
	rootCmd.AddCommand(serveCmd)
}

func Execute() error {
	return rootCmd.Execute()
}
