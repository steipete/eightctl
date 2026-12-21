package cmd

import (
	"context"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/steipete/eightctl/internal/client"
	"github.com/steipete/eightctl/internal/output"
)

func printRows(headers []string, rows []map[string]any) error {
	return output.PrintFields(output.Format(viper.GetString("output")), headers, rows, viper.GetStringSlice("fields"))
}

func readCommand(name string, read func(*client.Client, context.Context) (any, error)) *cobra.Command {
	return &cobra.Command{Use: name, RunE: func(cmd *cobra.Command, _ []string) error {
		if err := requireAuthFields(); err != nil {
			return err
		}
		result, err := read(configuredClient(), cmd.Context())
		if err != nil {
			return err
		}
		return printRows([]string{name}, []map[string]any{{name: result}})
	}}
}
