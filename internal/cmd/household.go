package cmd

import (
	"context"

	"github.com/spf13/cobra"

	"github.com/steipete/eightctl/internal/client"
)

var householdCmd = &cobra.Command{Use: "household", Short: "Household info"}

func init() {
	householdCmd.AddCommand(
		readCommand("summary", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Household().Summary(ctx) }),
		readCommand("schedule", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Household().Schedule(ctx) }),
		readCommand("current-set", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Household().CurrentSet(ctx) }),
		readCommand("invitations", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Household().Invitations(ctx) }),
		readCommand("devices", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Household().Devices(ctx) }),
		readCommand("users", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Household().Users(ctx) }),
		readCommand("guests", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Household().Guests(ctx) }),
	)
}
