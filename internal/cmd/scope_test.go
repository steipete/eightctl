package cmd

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestInvalidScopeBeforeConfig(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"status", "--side="}, "--side"},
		{[]string{"on", "--target-user-id", " \t"}, "--target-user-id"},
		{[]string{"off", "--side", "--quiet"}, "--side"},
		{[]string{"off", "--password", "--side=left"}, "--password"},
		{[]string{"off", "--email", "--side=left", "--email=user@example.invalid"}, "--email"},
		{[]string{"off", "--side=", "--side=right"}, "--side"},
		{[]string{"temp", "-40", "--client-secret", "--target-user-id=x"}, "--client-secret"},
		{[]string{"away", "on", "--side=", "--both"}, "--side"},
		{[]string{"temp", "-40", "--side"}, "--side"},
		{[]string{"temp", "20", "--target-user-id="}, "--target-user-id"},
		{[]string{"logout", "--email="}, "--email"},
		{[]string{"whoami", "--user-id="}, "--user-id"},
		{[]string{"--config", "", "status"}, "--config"},
		{[]string{"--config", "status"}, "command"},
		{[]string{"status", "--fields="}, "--fields"},
		{[]string{"status", "--fields", `""`}, "--fields"},
		{[]string{"status", "--fields=side, ,mode"}, "--fields"},
		{[]string{"sleep", "day", "--date", " "}, "--date"},
		{[]string{"presence", "--from="}, "--from"},
		{[]string{"travel", "delete-trip", "--trip", " "}, "--trip"},
		{[]string{"alarm", "delete", " "}, "alarm ID"},
		{[]string{"audio", "play", "--track="}, "--track"},
	}
	if testName := os.Getenv("EIGHTCTL_TEST_INVALID"); testName != "" {
		for _, tc := range cases {
			if strings.Join(tc.args, " ") != testName {
				continue
			}
			cmd, _, err := rootCmd.Find(slices.Clone(tc.args))
			if err != nil {
				t.Fatal(err)
			}
			if cmd != rootCmd {
				cmd.RunE = func(*cobra.Command, []string) error {
					t.Fatal("invalid scope reached command")
					return nil
				}
			}
			if err := execute(tc.args); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
			return
		}
		t.Fatal("unknown case")
	}
	missing := t.TempDir() + "/missing.yaml"
	for _, tc := range cases {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			t.Parallel()
			sub := exec.Command(os.Args[0], "-test.run=^TestInvalidScopeBeforeConfig$")
			for _, entry := range os.Environ() {
				if !strings.HasPrefix(entry, "EIGHTCTL_") {
					sub.Env = append(sub.Env, entry)
				}
			}
			sub.Env = append(sub.Env, "EIGHTCTL_TEST_INVALID="+strings.Join(tc.args, " "), "EIGHTCTL_CONFIG="+missing)
			if out, err := sub.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
		})
	}
}

func TestExplicitFlagLikeCredential(t *testing.T) {
	if err := validateOptions(offCmd, []string{"off", "--password=--side=left", "--email=--ops@example.invalid", "--side", "right"}); err != nil {
		t.Fatal(err)
	}
}
