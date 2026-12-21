package cmd

import (
	"github.com/spf13/cobra"
)

var featsCmd = &cobra.Command{
	Use:   "feats",
	Short: "List release features",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := requireAuthFields(); err != nil {
			return err
		}
		cl := configuredClient()
		feats, err := cl.ReleaseFeatures(cmd.Context())
		if err != nil {
			return err
		}
		rows := make([]map[string]any, 0, len(feats))
		for _, f := range feats {
			rows = append(rows, map[string]any{"title": f.Title, "body": f.Body})
		}
		return printRows([]string{"title", "body"}, rows)
	},
}
