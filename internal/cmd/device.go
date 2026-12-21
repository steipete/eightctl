package cmd

import (
	"context"

	"github.com/spf13/cobra"

	"github.com/steipete/eightctl/internal/client"
)

var deviceCmd = &cobra.Command{Use: "device", Short: "Device info and priming"}

func init() {
	deviceCmd.AddCommand(
		readCommand("info", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Device().Info(ctx) }),
		readCommand("peripherals", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Device().Peripherals(ctx) }),
		readCommand("owner", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Device().Owner(ctx) }),
		readCommand("warranty", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Device().Warranty(ctx) }),
		readCommand("online", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Device().Online(ctx) }),
		readCommand("priming-tasks", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Device().PrimingTasks(ctx) }),
		readCommand("priming-schedule", func(cl *client.Client, ctx context.Context) (any, error) { return cl.Device().PrimingSchedule(ctx) }),
	)
}
