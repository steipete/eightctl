package cmd

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/steipete/eightctl/internal/client"
)

var audioCmd = &cobra.Command{Use: "audio", Short: "Audio tracks and player"}

var audioTracksCmd = &cobra.Command{Use: "tracks", RunE: func(cmd *cobra.Command, args []string) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	return printTracks(configuredClient().Audio().Tracks(cmd.Context()))
}}

func audioAction(name string, run func(*client.AudioActions, context.Context) error) *cobra.Command {
	return &cobra.Command{Use: name, RunE: func(cmd *cobra.Command, _ []string) error {
		if err := requireAuthFields(); err != nil {
			return err
		}
		return run(configuredClient().Audio(), cmd.Context())
	}}
}

var (
	audioPlayCmd      = audioAction("play", func(a *client.AudioActions, ctx context.Context) error { return a.Play(ctx, viper.GetString("track")) })
	audioSeekCmd      = audioAction("seek", func(a *client.AudioActions, ctx context.Context) error { return a.Seek(ctx, viper.GetInt("position")) })
	audioVolumeCmd    = audioAction("volume", func(a *client.AudioActions, ctx context.Context) error { return a.Volume(ctx, viper.GetInt("level")) })
	audioFavoritesCmd = &cobra.Command{Use: "favorites", Short: "Favorite tracks"}
	audioFavAddCmd    = favoriteCommand("add", (*client.AudioActions).AddFavorite)
	audioFavRemoveCmd = favoriteCommand("remove", (*client.AudioActions).RemoveFavorite)
)

func favoriteCommand(name string, run func(*client.AudioActions, context.Context, string) error) *cobra.Command {
	cmd := audioAction(name, func(a *client.AudioActions, ctx context.Context) error {
		id := viper.GetString("track")
		if id == "" {
			return fmt.Errorf("--track required")
		}
		return run(a, ctx, id)
	})
	cmd.Flags().String("track", "", "track id")
	return cmd
}

func init() {
	audioPlayCmd.Flags().String("track", "", "track ID to play")
	audioSeekCmd.Flags().Int("position", 0, "position milliseconds")
	audioVolumeCmd.Flags().Int("level", 50, "volume level 0-100")
	audioFavoritesCmd.AddCommand(
		audioRead("list", "favorites", (*client.AudioActions).Favorites), audioFavAddCmd, audioFavRemoveCmd)
	audioCmd.AddCommand(
		audioTracksCmd,
		audioRead("categories", "data", (*client.AudioActions).Categories),
		audioRead("state", "state", (*client.AudioActions).PlayerState),
		audioPlayCmd,
		audioAction("pause", (*client.AudioActions).Pause),
		audioSeekCmd, audioVolumeCmd,
		audioAction("pair", (*client.AudioActions).Pair),
		audioRead("next", "next", (*client.AudioActions).RecommendedNext),
		audioFavoritesCmd,
	)
}

func audioRead(name, field string, read func(*client.AudioActions, context.Context) (any, error)) *cobra.Command {
	return audioAction(name, func(a *client.AudioActions, ctx context.Context) error {
		result, err := read(a, ctx)
		if err != nil {
			return err
		}
		return printRows([]string{field}, []map[string]any{{field: result}})
	})
}
