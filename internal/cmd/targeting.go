package cmd

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/steipete/eightctl/internal/client"
)

func addTargetingFlags(cmd *cobra.Command) {
	cmd.Flags().String("side", "", "target household side: left|right|solo")
	cmd.Flags().String("target-user-id", "", "set or query a specific household user ID")
}

func resolveSelectedTarget(ctx context.Context, cmd *cobra.Command, cl *client.Client) (*client.HouseholdUserTarget, error) {
	targetUserID, err := cmd.Flags().GetString("target-user-id")
	if err != nil {
		return nil, err
	}
	side, err := cmd.Flags().GetString("side")
	if err != nil {
		return nil, err
	}
	if targetUserID != "" && side != "" {
		return nil, fmt.Errorf("use either --target-user-id or --side, not both")
	}
	if side != "" {
		targets, err := cl.HouseholdUserTargets(ctx)
		if err != nil {
			return nil, err
		}
		return client.ResolveHouseholdSide(targets, side)
	}
	if targetUserID == "" {
		return nil, nil
	}

	targets, err := cl.HouseholdUserTargets(ctx)
	if err != nil {
		return &client.HouseholdUserTarget{UserID: targetUserID}, nil
	}
	for _, target := range targets {
		if target.UserID == targetUserID {
			return &target, nil
		}
	}
	return &client.HouseholdUserTarget{UserID: targetUserID}, nil
}

func resolveCommandTargets(ctx context.Context, cmd *cobra.Command, cl *client.Client) ([]client.HouseholdUserTarget, bool, error) {
	target, err := resolveSelectedTarget(ctx, cmd, cl)
	if err != nil {
		return nil, false, err
	}
	if target != nil {
		return []client.HouseholdUserTarget{*target}, true, nil
	}
	targets, err := cl.HouseholdUserTargets(ctx)
	if errors.Is(err, client.ErrInvalidHouseholdUser) {
		return nil, false, err
	}
	if err != nil || len(targets) == 0 {
		return nil, false, nil
	}
	return targets, true, nil
}

func targetSuffix(target *client.HouseholdUserTarget) string {
	scope := targetScope(target)
	if scope == "" {
		return ""
	}
	return " for " + scope
}

func targetScope(target *client.HouseholdUserTarget) string {
	if target == nil {
		return ""
	}
	if side := strings.TrimSpace(target.Side); side != "" {
		return "side " + side
	}
	if target.UserID != "" {
		return "user " + target.UserID
	}
	return ""
}

func targetListSuffix(targets []client.HouseholdUserTarget) string {
	if len(targets) == 0 {
		return ""
	}
	if len(targets) == 1 {
		target := targets[0]
		return targetSuffix(&target)
	}

	sides := []string{}
	for _, target := range targets {
		side := strings.TrimSpace(target.Side)
		if side == "" {
			return " for all discovered users"
		}
		sides = append(sides, side)
	}
	return " for sides " + strings.Join(sides, ", ")
}
