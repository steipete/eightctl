package cmd

import (
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var metricsCmd = &cobra.Command{
	Use:   "metrics",
	Short: "Sleep metrics",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return cmd.Help()
	},
}

var metricsTrendsCmd = &cobra.Command{Use: "trends", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	from, to, err := dateRangeFlags(cmd)
	if err != nil {
		return err
	}
	tz, err := resolveAPITimezone(viper.GetString("timezone"))
	if err != nil {
		return err
	}
	cl := configuredClient()
	var out any
	if err := cl.Metrics().Trends(cmd.Context(), from, to, tz, &out); err != nil {
		return err
	}
	return printRows([]string{"trends"}, []map[string]any{{"trends": out}})
}}

var metricsIntervalsCmd = &cobra.Command{Use: "intervals", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	id, err := cmd.Flags().GetString("id")
	if err != nil {
		return err
	}
	cl := configuredClient()
	var out any
	if err := cl.Metrics().Intervals(cmd.Context(), id, &out); err != nil {
		return err
	}
	return printRows([]string{"interval"}, []map[string]any{{"interval": out}})
}}

func init() {
	metricsTrendsCmd.Flags().String("from", "", "from date YYYY-MM-DD")
	metricsTrendsCmd.Flags().String("to", "", "to date YYYY-MM-DD")
	metricsIntervalsCmd.Flags().String("id", "", "session id")
	_ = metricsIntervalsCmd.MarkFlagRequired("id")

	metricsCmd.AddCommand(metricsTrendsCmd, metricsIntervalsCmd)
}

func dateRangeFlags(cmd *cobra.Command) (string, string, error) {
	from, err := cmd.Flags().GetString("from")
	if err != nil {
		return "", "", err
	}
	to, err := cmd.Flags().GetString("to")
	return from, to, err
}
