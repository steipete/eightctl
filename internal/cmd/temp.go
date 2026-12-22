package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/steipete/eightctl/internal/daemon"
)

var tempCmd = &cobra.Command{
	Use:                "temp <value>",
	Short:              "Set pod temperature (e.g., 68F, 20C, or heating level -100..100)",
	DisableFlagParsing: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if help, _ := cmd.Flags().GetBool("help"); help {
			return cmd.Help()
		}
		lvl, err := daemon.ParseTemp(cmd.Flags().Arg(0))
		if err != nil {
			return err
		}
		if err := requireAuthFields(); err != nil {
			return err
		}
		cl := configuredClient()
		targets, targeted, err := resolveCommandTargets(cmd.Context(), cmd, cl)
		if err != nil {
			return err
		}
		if targeted {
			for _, target := range targets {
				if err := cl.SetTemperatureForUser(cmd.Context(), target.UserID, lvl); err != nil {
					return err
				}
			}
			fmt.Printf("temperature set (level %d)%s\n", lvl, targetListSuffix(targets))
			return nil
		}

		if err := cl.SetTemperatureForUser(cmd.Context(), "", lvl); err != nil {
			return err
		}
		fmt.Printf("temperature set (level %d)\n", lvl)
		return nil
	},
}

func init() {
	addTargetingFlags(tempCmd)
}

// Move positional temperatures after -- while preserving option values, so pflag
// can parse inherited flags without mistaking a negative temperature for a flag.
func parseTemperatureFlags(cmd *cobra.Command, args []string) error {
	cmd.Flags().AddFlagSet(cmd.InheritedFlags())
	cmd.InitDefaultHelpFlag()
	var options, values []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			values = append(values, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && !isNegativeTempCandidate(arg) {
			options = append(options, arg)
			if name, _, hasValue := strings.Cut(strings.TrimPrefix(arg, "--"), "="); strings.HasPrefix(arg, "--") && !hasValue {
				flag := cmd.Flags().Lookup(name)
				if flag != nil && flag.NoOptDefVal == "" {
					if i+1 == len(args) {
						return fmt.Errorf("%s requires a value", arg)
					}
					i++
					options = append(options, args[i])
				}
			}
		} else {
			values = append(values, arg)
		}
	}
	options = append(options, "--")
	if err := cmd.Flags().Parse(append(options, values...)); err != nil {
		return err
	}
	if help, _ := cmd.Flags().GetBool("help"); help {
		return nil
	}
	if cmd.Flags().NArg() != 1 {
		return fmt.Errorf("requires exactly 1 temperature value")
	}
	return nil
}

func isNegativeTempCandidate(arg string) bool {
	if len(arg) < 2 || arg[0] != '-' {
		return false
	}
	b := arg[1]
	return (b >= '0' && b <= '9') || b == '.'
}
