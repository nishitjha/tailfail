package main

import (
	"os"

	"github.com/nishitjha/tailfail/cli"
)

func main() {
	if err := cli.Execute(); err != nil {
		os.Exit(1)
	}
}
