// Command ultra-install provides subcommand-based planning and Ansible installation.
package main

import (
	"fmt"
	"os"
)

func main() {
	args := os.Args[1:]
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h" || args[0] == "help") {
		fmt.Println(
			"Usage: ultra-install <command> [options]\nUse make deploy for production replacement, or <command> --help for command options.",
		)
		return
	}
	if len(args) > 0 && args[0] == "candidate-schema-binding" {
		if len(args) != 1 {
			fmt.Fprintln(os.Stderr, "ultra-install: candidate-schema-binding takes no arguments")
			os.Exit(2)
		}
		if err := writeCandidateSchemaBinding(os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "ultra-install: candidate schema binding:", err)
			os.Exit(1)
		}
		return
	}
	if len(args) > 0 && args[0] == "clean-reinstall-inspect" {
		os.Exit(runCleanReinstallInspect(args[1:], os.Stdout, os.Stderr))
	}
	if handlePlanSubcommand(args) {
		return
	}
	fmt.Fprintln(os.Stderr, "ultra-install: unknown command; use ultra-install --help")
	os.Exit(2)
}
