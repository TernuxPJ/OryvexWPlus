package main

import (
	"context"
	"fmt"
	"os"

	"github.com/carlmjohnson/versioninfo"
	"github.com/peterbourgon/ff/v4"
)

const defaultVersion = "v1.4.5"

var version string = ""

func resolvedVersion() string {
	if version != "" {
		return version
	}
	if s := versioninfo.Short(); s != "" && s != "unknown" {
		return s
	}
	return defaultVersion
}

func versionCmd(rootConfig *rootConfig) {
	command := &ff.Command{
		Name:      "version",
		ShortHelp: "displays OryvexW+ version",
		Exec: func(ctx context.Context, args []string) error {
			fmt.Fprintf(os.Stdout, "OryvexW+ %s\n", resolvedVersion())
			return nil
		},
	}
	rootConfig.command.Subcommands = append(rootConfig.command.Subcommands, command)
}
