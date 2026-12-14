package main

import (
	"github.com/spf13/cobra"
)

// ExitError wraps an error with a deterministic CLI exit code.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error {
	return e.Err
}

func newRootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cloudguard",
		Short: "Hybrid static + AI Infrastructure as Code (IaC) security and cost auditor",
		Long: "CloudGuard audits Dockerfiles, Docker Compose files, and Terraform configurations\n" +
			"for security vulnerabilities and cloud cost waste using an AST-based static engine\n" +
			"and optional Gemini AI contextual remediation.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	cmd.AddCommand(
		newScanCmd(),
		newInitCmd(),
		newRulesCmd(),
		newVersionCmd(),
	)

	return cmd
}
