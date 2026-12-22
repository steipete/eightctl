package cmd

import (
	"context"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/steipete/eightctl/internal/client"
)

var alarmCmd = &cobra.Command{
	Use:   "alarm",
	Short: "Manage alarms",
}

var alarmListCmd = &cobra.Command{
	Use:   "list",
	Short: "List alarms",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := requireAuthFields(); err != nil {
			return err
		}
		cl := configuredClient()
		return runAlarmListWithClient(cmd.Context(), cl)
	},
}

func runAlarmListWithClient(ctx context.Context, cl *client.Client) error {
	alarms, err := cl.ListAlarms(ctx)
	if err != nil {
		return err
	}
	rows := make([]map[string]any, 0, len(alarms))
	for _, a := range alarms {
		var sound any
		if viper.GetString("output") != "json" {
			sound = ""
		}
		if a.Sound != nil {
			sound = *a.Sound
		}
		rows = append(rows, map[string]any{
			"id":        a.ID,
			"time":      a.Time,
			"enabled":   a.Enabled,
			"days":      a.DaysOfWeek,
			"vibration": a.Vibration,
			"sound":     sound,
		})
	}
	return printRows([]string{"id", "time", "enabled", "days", "vibration", "sound"}, rows)
}

var alarmCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create an alarm",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := requireAuthFields(); err != nil {
			return err
		}
		timeStr := viper.GetString("time")
		if timeStr == "" {
			return fmt.Errorf("--time required")
		}
		days := viper.GetIntSlice("days")
		if len(days) == 0 {
			return fmt.Errorf("--days required (comma separated 0=Sun..6=Sat)")
		}
		sound := viper.GetString("sound")
		var soundPtr *string
		if sound != "" {
			soundPtr = &sound
		}
		cl := configuredClient()
		alarm := client.Alarm{
			Enabled:    !viper.GetBool("disabled"),
			Time:       timeStr,
			DaysOfWeek: days,
			Vibration:  !viper.GetBool("no-vibration"),
			Sound:      soundPtr,
		}
		res, err := cl.CreateAlarm(cmd.Context(), alarm)
		if err != nil {
			return err
		}
		fmt.Printf("created alarm %s\n", res.ID)
		return nil
	},
}

func requireAlarmID(cmd *cobra.Command, args []string) error {
	if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
		return fmt.Errorf("%s requires one non-empty alarm ID", cmd.CommandPath())
	}
	return nil
}

var alarmUpdateCmd = &cobra.Command{
	Use:   "update <id>",
	Short: "Update an alarm",
	Args:  requireAlarmID,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := requireAuthFields(); err != nil {
			return err
		}
		patch := map[string]any{}
		if f := viper.GetString("time"); f != "" {
			patch["time"] = f
		}
		if days := viper.GetIntSlice("days"); len(days) > 0 {
			patch["daysOfWeek"] = days
		}
		if cmd.Flags().Changed("enabled") {
			patch["enabled"] = viper.GetBool("enabled")
		}
		if cmd.Flags().Changed("no-vibration") {
			patch["vibration"] = !viper.GetBool("no-vibration")
		}
		if sound := viper.GetString("sound"); sound != "" {
			patch["sound"] = sound
		}
		if len(patch) == 0 {
			return fmt.Errorf("no fields to update")
		}
		cl := configuredClient()
		if _, err := cl.UpdateAlarm(cmd.Context(), args[0], patch); err != nil {
			return err
		}
		fmt.Println("updated")
		return nil
	},
}

var alarmDeleteCmd = &cobra.Command{
	Use:   "delete <id>",
	Short: "Delete an alarm",
	Args:  requireAlarmID,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := requireAuthFields(); err != nil {
			return err
		}
		cl := configuredClient()
		if err := cl.DeleteAlarm(cmd.Context(), args[0]); err != nil {
			return err
		}
		fmt.Println("deleted")
		return nil
	},
}

func init() {
	for _, command := range []*cobra.Command{alarmCreateCmd, alarmUpdateCmd} {
		command.Flags().String("time", "", "HH:MM time")
		command.Flags().IntSlice("days", nil, "Comma-separated days 0=Sun..6=Sat")
		command.Flags().Bool("no-vibration", false, "Disable vibration")
		command.Flags().String("sound", "", "Sound id")
	}
	alarmCreateCmd.Flags().Bool("disabled", false, "Create disabled")
	alarmUpdateCmd.Flags().Bool("enabled", true, "Set enabled true/false")
	alarmCmd.AddCommand(alarmListCmd, alarmCreateCmd, alarmUpdateCmd, alarmDeleteCmd, alarmSnoozeCmd, alarmDismissCmd, alarmDismissAllCmd, alarmVibeCmd)
}

var alarmSnoozeCmd = &cobra.Command{Use: "snooze <id>", Args: requireAlarmID, RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	cl := configuredClient()
	return cl.Alarms().Snooze(cmd.Context(), args[0])
}}

var alarmDismissCmd = &cobra.Command{Use: "dismiss <id>", Args: requireAlarmID, RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	cl := configuredClient()
	return cl.Alarms().Dismiss(cmd.Context(), args[0])
}}

var alarmDismissAllCmd = &cobra.Command{Use: "dismiss-all", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	cl := configuredClient()
	return cl.Alarms().DismissAll(cmd.Context())
}}

var alarmVibeCmd = &cobra.Command{Use: "vibration-test", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	cl := configuredClient()
	return cl.Alarms().VibrationTest(cmd.Context())
}}
