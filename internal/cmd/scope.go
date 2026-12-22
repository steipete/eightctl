package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

// Validate each occurrence before pflag can swallow the next selector or
// overwrite an earlier value. An explicit --name=value is unambiguous.
func validateOptions(cmd *cobra.Command, args []string) error {
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			break
		}
		raw, ok := strings.CutPrefix(args[i], "--")
		if !ok {
			continue
		}
		name, value, attached := strings.Cut(raw, "=")
		f := cmd.Flag(name)
		if f == nil || f.NoOptDefVal != "" {
			continue
		}
		if !attached {
			i++
			if i == len(args) || strings.HasPrefix(args[i], "--") || args[i] == "-h" || args[i] == "-v" {
				return fmt.Errorf("--%s requires a value (use --%s=VALUE for a leading dash)", name, name)
			}
			value = args[i]
		}
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("--%s requires a non-empty value", name)
		}
	}
	return nil
}
