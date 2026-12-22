package cmd

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/steipete/eightctl/internal/client"
)

var baseCmd = &cobra.Command{Use: "base", Short: "Adjustable base controls"}

var baseInfoCmd = readCommand("info", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Base().Info(ctx) })

var baseAngleCmd = &cobra.Command{Use: "angle", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	head := viper.GetInt("head")
	foot := viper.GetInt("foot")
	cl := configuredClient()
	return cl.Base().SetAngle(cmd.Context(), head, foot)
}}

var basePresetsCmd = readCommand("presets", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Base().Presets(ctx) })

var basePresetRunCmd = &cobra.Command{Use: "preset-run", RunE: func(cmd *cobra.Command, args []string) error {
	name := viper.GetString("name")
	if name == "" {
		return fmt.Errorf("--name required")
	}
	if err := requireAuthFields(); err != nil {
		return err
	}
	cl := configuredClient()
	return cl.Base().RunPreset(cmd.Context(), name)
}}

var baseTestCmd = &cobra.Command{Use: "test", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	cl := configuredClient()
	return cl.Base().VibrationTest(cmd.Context())
}}

func init() {
	baseAngleCmd.Flags().Int("head", 0, "head angle")
	baseAngleCmd.Flags().Int("foot", 0, "foot angle")
	basePresetRunCmd.Flags().String("name", "", "preset name")

	baseCmd.AddCommand(baseInfoCmd, baseAngleCmd, basePresetsCmd, basePresetRunCmd, baseTestCmd)
}
