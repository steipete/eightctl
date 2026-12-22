package cmd

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"charm.land/log/v2"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/steipete/eightctl/internal/client"
	"github.com/steipete/eightctl/internal/config"
	"github.com/steipete/eightctl/internal/tokencache"
)

var (
	rootCmd = &cobra.Command{
		Use:   "eightctl",
		Short: "Control your Eight Sleep Pod from the terminal",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().NFlag() != 0 {
				return fmt.Errorf("expected a command after global options")
			}
			return cmd.Help()
		},
		Version: Version,
	}
	logger = log.New(os.Stderr)
)

// Execute is the entry point for main.
func Execute() {
	if err := execute(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

func execute(args []string) error {
	if cmd, _, err := rootCmd.Find(slices.Clone(args)); err == nil {
		if err := validateOptions(cmd, args); err != nil {
			return err
		}
	}
	rootCmd.SetArgs(args)
	return rootCmd.Execute()
}

func init() {
	rootCmd.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		if cmd == tempCmd {
			if err := parseTemperatureFlags(cmd, args); err != nil {
				return err
			}
			if help, _ := cmd.Flags().GetBool("help"); help {
				return nil
			}
		}
		if cmd.Flags().Changed("fields") {
			fields, err := cmd.Flags().GetStringSlice("fields")
			if err != nil {
				return err
			}
			if len(fields) == 0 || slices.ContainsFunc(fields, func(name string) bool { return strings.TrimSpace(name) == "" }) {
				return fmt.Errorf("--fields requires non-empty field names")
			}
		}
		if cmd == rootCmd {
			return nil
		}
		// A flag name belongs to the executing command, not its last registered sibling.
		if err := viper.BindPFlags(cmd.LocalNonPersistentFlags()); err != nil {
			return err
		}
		return initConfig()
	}
	rootCmd.SetVersionTemplate("{{.Version}}\n")

	rootCmd.PersistentFlags().String("config", "", "config file (default ~/.config/eightctl/config.yaml)")
	rootCmd.PersistentFlags().BoolP("verbose", "v", false, "verbose logging")
	rootCmd.PersistentFlags().String("email", "", "Eight Sleep account email")
	rootCmd.PersistentFlags().String("password", "", "Eight Sleep account password")
	rootCmd.PersistentFlags().String("client-id", "", "Eight Sleep client ID (optional; defaults to public app client)")
	rootCmd.PersistentFlags().String("client-secret", "", "Eight Sleep client secret (optional; defaults to public app client)")
	rootCmd.PersistentFlags().String("user-id", "", "Eight Sleep user ID")
	rootCmd.PersistentFlags().String("timezone", "local", "IANA timezone (e.g., America/New_York) or 'local'")
	rootCmd.PersistentFlags().String("output", "table", "output format: table|json|csv")
	rootCmd.PersistentFlags().StringSlice("fields", []string{}, "output fields filter")
	rootCmd.PersistentFlags().Bool("quiet", false, "suppress config load message")

	viper.BindPFlag("config", rootCmd.PersistentFlags().Lookup("config"))
	viper.BindPFlag("verbose", rootCmd.PersistentFlags().Lookup("verbose"))
	viper.BindPFlag("email", rootCmd.PersistentFlags().Lookup("email"))
	viper.BindPFlag("password", rootCmd.PersistentFlags().Lookup("password"))
	viper.BindPFlag("client_id", rootCmd.PersistentFlags().Lookup("client-id"))
	viper.BindPFlag("client_secret", rootCmd.PersistentFlags().Lookup("client-secret"))
	viper.BindPFlag("user_id", rootCmd.PersistentFlags().Lookup("user-id"))
	viper.BindPFlag("timezone", rootCmd.PersistentFlags().Lookup("timezone"))
	viper.BindPFlag("output", rootCmd.PersistentFlags().Lookup("output"))
	viper.BindPFlag("fields", rootCmd.PersistentFlags().Lookup("fields"))
	viper.BindPFlag("config-quiet", rootCmd.PersistentFlags().Lookup("quiet"))

	rootCmd.AddCommand(
		onCmd, offCmd, awayCmd, tempCmd, statusCmd, tracksCmd, featsCmd,
		sleepCmd, daemonCmd, alarmCmd, scheduleCmd, presenceCmd, tempModeCmd,
		audioCmd, baseCmd, deviceCmd, metricsCmd, autopilotCmd, travelCmd,
		householdCmd, versionCmd, whoamiCmd, logoutCmd,
	)
}

func initConfig() error {
	_, err := config.Load(viper.GetViper(), viper.GetString("config"), viper.GetBool("config-quiet"))
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	if err := config.WarnInsecurePerms(viper.ConfigFileUsed()); err != nil {
		logger.Warn(err.Error())
	}

	if viper.GetBool("verbose") {
		log.SetLevel(log.DebugLevel)
	}
	return nil
}

func configuredClient() *client.Client {
	return client.New(
		viper.GetString("email"), viper.GetString("password"), viper.GetString("user_id"),
		viper.GetString("client_id"), viper.GetString("client_secret"),
	)
}

func requireAuthFields() error {
	c := configuredClient()
	if cached, err := tokencache.Load(c.Identity()); err == nil {
		if cached.UserID != "" && c.UserID == "" {
			viper.Set("user_id", cached.UserID)
		}
		return nil
	} else if errors.Is(err, tokencache.ErrAmbiguousAccount) {
		return err
	}

	missing := []string{}
	if c.Email == "" {
		missing = append(missing, "email")
	}
	if c.Password == "" {
		missing = append(missing, "password")
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required auth fields: %s", strings.Join(missing, ", "))
	}
	return nil
}
