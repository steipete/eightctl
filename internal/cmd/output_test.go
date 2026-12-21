package cmd

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/spf13/viper"

	"github.com/steipete/eightctl/internal/client"
)

func TestSelectedOutputFields(t *testing.T) {
	for _, format := range []string{"table", "csv", "json"} {
		t.Run(format, func(t *testing.T) {
			resetViper(t)
			t.Cleanup(viper.Reset)
			viper.Set("output", format)
			viper.Set("fields", []string{"score", "date"})
			text, err := captureAwayStatus(t, func() error {
				return printRows([]string{"date", "score", "duration"}, []map[string]any{{"date": "2026-09-12", "score": 88, "duration": 3600}})
			})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(text, "duration") || strings.Contains(text, "<nil>") {
				t.Fatalf("unselected field leaked: %s", text)
			}
			switch format {
			case "csv":
				if text != "score,date\n88,2026-09-12\n" {
					t.Fatalf("CSV = %q", text)
				}
			case "table":
				if got := strings.Fields(text); strings.Join(got, ",") != "score,date,88,2026-09-12" {
					t.Fatalf("table = %q", text)
				}
			case "json":
				var rows []map[string]any
				if err := json.Unmarshal([]byte(text), &rows); err != nil {
					t.Fatal(err)
				}
				if len(rows) != 1 || len(rows[0]) != 2 || rows[0]["score"] != float64(88) {
					t.Fatalf("JSON = %s", text)
				}
			}
		})
	}
}

func useOutputFixture(t *testing.T) {
	t.Helper()
	useTempKeyring(t)
	resetViper(t)
	t.Cleanup(viper.Reset)
	viper.Set("email", "fixture@example.invalid")
	viper.Set("password", "fixture")
}

func TestReadCommandUsesConfiguredIdentityAndReturnsNamedData(t *testing.T) {
	useOutputFixture(t)
	viper.Set("user_id", "selected")
	viper.Set("output", "json")
	command := readCommand("summary", func(cl *client.Client, ctx context.Context) (any, error) {
		if cl.UserID != "selected" || ctx != t.Context() {
			t.Fatal("lost the selected user or command context")
		}
		return map[string]bool{"active": true}, nil
	})
	command.SetContext(t.Context())
	text, err := captureAwayStatus(t, func() error { return command.RunE(command, nil) })
	if err != nil {
		t.Fatal(err)
	}
	var data []map[string]map[string]bool
	if err := json.Unmarshal([]byte(text), &data); err != nil || len(data) != 1 || !data[0]["summary"]["active"] {
		t.Fatalf("summary = %s, err = %v", text, err)
	}
}

func TestAudioReadKeepsOutputFieldSeparateFromCommandName(t *testing.T) {
	useOutputFixture(t)
	viper.Set("output", "csv")
	command := audioRead("categories", "data", func(*client.AudioActions, context.Context) (any, error) {
		return "sound", nil
	})
	command.SetContext(t.Context())
	text, err := captureAwayStatus(t, func() error { return command.RunE(command, nil) })
	if err != nil || text != "data\nsound\n" {
		t.Fatalf("output=%q, err=%v", text, err)
	}
}
