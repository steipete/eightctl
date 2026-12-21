package cmd

import (
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var sleepCmd = &cobra.Command{
	Use:   "sleep",
	Short: "Sleep analytics commands",
}

var sleepDayCmd = &cobra.Command{
	Use:   "day",
	Short: "Fetch sleep metrics for a date (YYYY-MM-DD)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := requireAuthFields(); err != nil {
			return err
		}
		date, err := cmd.Flags().GetString("date")
		if err != nil {
			return err
		}
		tz, err := resolveAPITimezone(viper.GetString("timezone"))
		if err != nil {
			return err
		}
		if date == "" {
			date, err = currentDate(tz)
			if err != nil {
				return err
			}
		}
		cl := configuredClient()
		day, err := cl.GetSleepDay(cmd.Context(), date, tz)
		if err != nil {
			return err
		}
		rows := []map[string]any{
			{
				"date":           day.Date,
				"score":          day.Score,
				"tnt":            day.Tnt,
				"resp_rate":      day.Respiratory,
				"heart_rate":     day.HeartRate,
				"duration":       day.Duration,
				"latency_asleep": day.LatencyAsleep,
				"latency_out":    day.LatencyOut,
				"hrv_score":      day.SleepQuality.HRV.Score,
			},
		}
		return printRows([]string{"date", "score", "duration", "latency_asleep", "latency_out", "tnt", "resp_rate", "heart_rate", "hrv_score"}, rows)
	},
}

func init() {
	sleepDayCmd.Flags().String("date", "", "date YYYY-MM-DD (default today)")
	sleepCmd.AddCommand(sleepDayCmd)
}
