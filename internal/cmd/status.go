package cmd

import (
	"context"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/steipete/eightctl/internal/client"
)

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show device status",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := requireAuthFields(); err != nil {
			return err
		}
		cl := configuredClient()
		allSides, err := cmd.Flags().GetBool("all-sides")
		if err != nil {
			return err
		}
		target, err := resolveSelectedTarget(cmd.Context(), cmd, cl)
		if err != nil {
			return err
		}
		if allSides && target != nil {
			return fmt.Errorf("use --all-sides by itself, not with --side or --target-user-id")
		}
		var rows []map[string]any
		var headers []string
		if allSides {
			targets, err := cl.HouseholdUserTargets(cmd.Context())
			if err != nil {
				return err
			}
			rows, err = householdStatusRows(cmd.Context(), cl, targets)
			if err != nil {
				return err
			}
			headers = householdStatusHeaders()
		} else {
			rows, headers, err = defaultStatusRows(cmd.Context(), cl, target)
			if err != nil {
				return err
			}
		}
		return printRows(headers, rows)
	},
}

func init() {
	addTargetingFlags(statusCmd)
	statusCmd.Flags().Bool("all-sides", false, "show status for all discovered household sides")
}

func defaultStatusRows(ctx context.Context, cl *client.Client, target *client.HouseholdUserTarget) ([]map[string]any, []string, error) {
	if target != nil {
		rows, err := householdStatusRows(ctx, cl, []client.HouseholdUserTarget{*target})
		if err != nil {
			return nil, nil, err
		}
		return rows, householdStatusHeaders(), nil
	}
	targets, err := cl.HouseholdUserTargets(ctx)
	if errors.Is(err, client.ErrInvalidHouseholdUser) {
		return nil, nil, err
	}
	if err == nil && len(targets) > 0 {
		rows, err := householdStatusRows(ctx, cl, targets)
		if err != nil {
			return nil, nil, err
		}
		return rows, householdStatusHeaders(), nil
	}

	st, err := cl.GetStatusForUser(ctx, "")
	if err != nil {
		return nil, nil, err
	}
	return []map[string]any{{"mode": st.CurrentState.Type, "level": st.CurrentLevel}}, []string{"mode", "level"}, nil
}

func householdStatusRows(ctx context.Context, cl *client.Client, targets []client.HouseholdUserTarget) ([]map[string]any, error) {
	rows := make([]map[string]any, 0, len(targets))
	for _, current := range targets {
		st, err := cl.GetStatusForUser(ctx, current.UserID)
		if err != nil {
			return nil, err
		}
		rows = append(rows, map[string]any{
			"side":    current.SideLabel(),
			"name":    current.DisplayName(),
			"user_id": current.UserID,
			"mode":    st.CurrentState.Type,
			"level":   st.CurrentLevel,
		})
	}
	return rows, nil
}

func householdStatusHeaders() []string {
	return []string{"side", "name", "user_id", "mode", "level"}
}
