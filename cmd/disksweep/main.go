package main

import (
	"os"

	"github.com/x0c/disksweep/internal/cli"
)

var (
	version     = "dev"
	buildCommit = "dev"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], version, buildCommit))
}
