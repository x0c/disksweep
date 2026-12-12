package main

import (
	"os"

	"disksweep/internal/cli"
)

var (
	version     = "dev"
	buildCommit = "dev"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], version, buildCommit))
}
