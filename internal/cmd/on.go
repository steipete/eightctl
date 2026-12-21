package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

var onCmd = &cobra.Command{
	Use:   "on",
	Short: "Turn pod on",
	RunE:  func(cmd *cobra.Command, args []string) error { return runPower(cmd, true) },
}

func runPower(cmd *cobra.Command, on bool) error {
	if err := requireAuthFields(); err != nil {
		return err
	}
	cl := configuredClient()
	setPower := cl.TurnOffForUser
	state := "off"
	if on {
		setPower = cl.TurnOnForUser
		state = "on"
	}
	targets, targeted, err := resolveCommandTargets(cmd.Context(), cmd, cl)
	if err != nil {
		return err
	}
	if targeted {
		for _, target := range targets {
			if err := setPower(cmd.Context(), target.UserID); err != nil {
				return err
			}
		}
		fmt.Printf("pod turned %s%s\n", state, targetListSuffix(targets))
		return nil
	}

	if err := setPower(cmd.Context(), ""); err != nil {
		return err
	}
	fmt.Printf("pod turned %s\n", state)
	return nil
}

func init() {
	addTargetingFlags(onCmd)
}
