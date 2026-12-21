package cmd

import (
	"context"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/steipete/eightctl/internal/client"
)

var autopilotCmd = &cobra.Command{Use: "autopilot", Short: "Autopilot settings"}

var (
	autopilotDetailsCmd = readCommand("details", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Autopilot().Details(ctx) })
	autopilotHistoryCmd = readCommand("history", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Autopilot().History(ctx) })
	autopilotRecapCmd   = readCommand("recap", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Autopilot().Recap(ctx) })
)

var autopilotLevelCmd = &cobra.Command{Use: "level-suggestions", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	return configuredClient().Autopilot().SetLevelSuggestions(cmd.Context(), viper.GetBool("enabled"))
}}

var autopilotSnoreCmd = &cobra.Command{Use: "snore-mitigation", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	return configuredClient().Autopilot().SetSnoreMitigation(cmd.Context(), viper.GetBool("enabled"))
}}

func init() {
	autopilotLevelCmd.Flags().Bool("enabled", true, "enable or disable")
	autopilotSnoreCmd.Flags().Bool("enabled", true, "enable or disable")

	autopilotCmd.AddCommand(autopilotDetailsCmd, autopilotHistoryCmd, autopilotRecapCmd, autopilotLevelCmd, autopilotSnoreCmd)
}
