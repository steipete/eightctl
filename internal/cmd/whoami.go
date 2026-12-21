package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var whoamiCmd = &cobra.Command{
	Use:   "whoami",
	Short: "Show configured user ID",
	RunE: func(cmd *cobra.Command, args []string) error {
		if viper.GetString("user_id") == "" {
			if err := requireAuthFields(); err != nil {
				return err
			}
		}
		cl := configuredClient()
		if err := cl.EnsureUserID(cmd.Context()); err != nil {
			return err
		}
		fmt.Printf("UserID: %s\n", cl.UserID)
		return nil
	},
}
