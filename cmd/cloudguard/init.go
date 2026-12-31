package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/rajendra912/cloudguard/internal/config"
	"github.com/rajendra912/cloudguard/internal/models"
	"github.com/spf13/cobra"
)

func newInitCmd() *cobra.Command {
	var force bool

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Generate a starter .cloudguard.yaml configuration file",
		Long:  "Creates a well-documented .cloudguard.yaml template in the current directory.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			target := config.DefaultConfigFileName
			if err := writeConfigTemplate(target, force); err != nil {
				return &ExitError{Code: models.ExitCodeError, Err: err}
			}

			absPath, err := filepath.Abs(target)
			if err != nil {
				absPath = target
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Created %s\n", absPath)
			return nil
		},
	}

	cmd.Flags().BoolVarP(&force, "force", "f", false, "Overwrite existing .cloudguard.yaml if it already exists")

	return cmd
}

func writeConfigTemplate(path string, force bool) error {
	flags := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	if !force {
		flags = os.O_CREATE | os.O_WRONLY | os.O_EXCL
	}

	f, err := os.OpenFile(path, flags, 0o644)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists (use --force to overwrite)", path)
		}
		return fmt.Errorf("create %s: %w", path, err)
	}

	_, writeErr := f.WriteString(config.DefaultTemplate())
	closeErr := f.Close()
	if writeErr != nil {
		return fmt.Errorf("write %s: %w", path, writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close %s: %w", path, closeErr)
	}
	return nil
}
