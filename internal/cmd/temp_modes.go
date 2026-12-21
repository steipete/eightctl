package cmd

import (
	"context"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/steipete/eightctl/internal/client"
)

var tempModeCmd = &cobra.Command{
	Use:   "tempmode",
	Short: "Temperature modes (nap, hot-flash, temp events)",
}

var (
	tempNapCmd = &cobra.Command{Use: "nap", Short: "Nap mode controls"}
	tempHotCmd = &cobra.Command{Use: "hotflash", Short: "Hot-flash mode controls"}
)

func modeAction(name string, run func(*client.TempModes, context.Context) error) *cobra.Command {
	return &cobra.Command{Use: name, RunE: func(cmd *cobra.Command, _ []string) error {
		if err := requireAuthFields(); err != nil {
			return err
		}
		return run(configuredClient().TempModes(), cmd.Context())
	}}
}

func modeStatus(read func(*client.TempModes, context.Context, any) error) *cobra.Command {
	return modeAction("status", func(mode *client.TempModes, ctx context.Context) error {
		var out map[string]any
		if err := read(mode, ctx, &out); err != nil {
			return err
		}
		return printRows(mapKeys(out), []map[string]any{out})
	})
}

var tempEventsCmd = &cobra.Command{Use: "events", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	cl := configuredClient()
	from := viper.GetString("from")
	to := viper.GetString("to")
	var out any
	if err := cl.TempModes().TempEvents(cmd.Context(), from, to, &out); err != nil {
		return err
	}
	return printRows([]string{"events"}, []map[string]any{{"events": out}})
}}

func init() {
	tempNapCmd.AddCommand(
		modeAction("on", (*client.TempModes).NapActivate),
		modeAction("off", (*client.TempModes).NapDeactivate),
		modeAction("extend", (*client.TempModes).NapExtend),
		modeStatus((*client.TempModes).NapStatus),
	)
	tempHotCmd.AddCommand(
		modeAction("on", (*client.TempModes).HotFlashActivate),
		modeAction("off", (*client.TempModes).HotFlashDeactivate),
		modeStatus((*client.TempModes).HotFlashStatus),
	)
	tempEventsCmd.Flags().String("from", "", "from date (YYYY-MM-DD UTC) or RFC3339 timestamp")
	tempEventsCmd.Flags().String("to", "", "to date (YYYY-MM-DD UTC) or RFC3339 timestamp")

	tempModeCmd.AddCommand(tempNapCmd, tempHotCmd, tempEventsCmd)
}
