package cmd

import (
	"github.com/spf13/cobra"

	"github.com/steipete/eightctl/internal/client"
)

var tracksCmd = &cobra.Command{
	Use:   "tracks",
	Short: "List audio tracks",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := requireAuthFields(); err != nil {
			return err
		}
		return printTracks(configuredClient().ListTracks(cmd.Context()))
	},
}

func printTracks(tracks []client.AudioTrack, err error) error {
	if err != nil {
		return err
	}
	rows := make([]map[string]any, 0, len(tracks))
	for _, t := range tracks {
		rows = append(rows, map[string]any{"id": t.ID, "title": t.Title, "type": t.Type})
	}
	return printRows([]string{"id", "title", "type"}, rows)
}
