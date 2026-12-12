package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

func TestLoadReadsConfigAndEnv(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(strings.Join([]string{
		"email: file@example.com",
		"password: file-pass",
		"user_id: user-file",
		"timezone: Europe/Vienna",
		"output: json",
		"fields:",
		"  - score",
		"verbose: true",
	}, "\n")), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("EIGHTCTL_PASSWORD", "env-pass")

	got, err := Load(viper.New(), cfgPath, true)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Email != "file@example.com" {
		t.Fatalf("Email = %q", got.Email)
	}
	if got.Password != "env-pass" {
		t.Fatalf("Password = %q, want env override", got.Password)
	}
	if got.UserID != "user-file" || got.Timezone != "Europe/Vienna" || got.Output != "json" || !got.Verbose {
		t.Fatalf("config = %+v", got)
	}
	if len(got.Fields) != 1 || got.Fields[0] != "score" {
		t.Fatalf("Fields = %#v", got.Fields)
	}
}

func TestLoadDefaultsWhenConfigMissing(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	got, err := Load(viper.New(), "", true)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got.Timezone != "local" || got.Output != "table" {
		t.Fatalf("defaults = %+v", got)
	}
}

func TestLoadConfigSelectedByEnvironment(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	path := filepath.Join(dir, "selected.yaml")
	if err := os.WriteFile(path, []byte("user_id: environment-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EIGHTCTL_CONFIG", path)
	v := viper.New()
	got, err := Load(v, "", true)
	if err != nil {
		t.Fatal(err)
	}
	if got.UserID != "environment-file" || v.ConfigFileUsed() != path {
		t.Fatalf("environment-selected file ignored: user_id=%q file=%q", got.UserID, v.ConfigFileUsed())
	}

	explicit := filepath.Join(dir, "explicit.yaml")
	if err := os.WriteFile(explicit, []byte("user_id: explicit-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = Load(viper.New(), explicit, true)
	if err != nil || got.UserID != "explicit-file" {
		t.Fatalf("explicit config must override environment: user_id=%q error=%v", got.UserID, err)
	}
}

func TestLoadReportsEnvironmentSelectedFileErrors(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	for _, filename := range []string{"missing.yaml", "malformed.yaml"} {
		t.Run(filename, func(t *testing.T) {
			path := filepath.Join(dir, filename)
			if filename == "malformed.yaml" {
				if err := os.WriteFile(path, []byte("schedule: ["), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("EIGHTCTL_CONFIG", path)
			if _, err := Load(viper.New(), "", true); err == nil {
				t.Fatal("invalid environment-selected file was ignored")
			}
		})
	}
}

func TestLoadReportsFileErrors(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if _, err := Load(viper.New(), filepath.Join(t.TempDir(), "missing.yaml"), true); err == nil {
		t.Error("explicit missing config was ignored")
	}
	dir := filepath.Join(os.Getenv("HOME"), ".config", "eightctl")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("schedule: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, selected := range []string{path, ""} {
		if _, err := Load(viper.New(), selected, true); err == nil {
			t.Errorf("malformed config %q was ignored", selected)
		}
	}
}

func TestWarnInsecurePermsSkipsWindowsMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("email: x"), 0o666); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := warnInsecurePerms(path, "windows"); err != nil {
		t.Fatalf("windows synthetic mode warned: %v", err)
	}

	unixPath := filepath.Join(t.TempDir(), "unix.yaml")
	if err := os.WriteFile(unixPath, []byte("email: x"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.Chmod(unixPath, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if err := warnInsecurePerms(unixPath, "linux"); err == nil {
		t.Fatal("linux mode 644 should still warn")
	}
}

func TestWarnInsecurePerms(t *testing.T) {
	if runtime.GOOS == "windows" {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte("output: json"), 0o666); err != nil {
			t.Fatal(err)
		}
		if err := WarnInsecurePerms(path); err != nil {
			t.Fatal(err)
		}
		return
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("email: x"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if err := WarnInsecurePerms(path); err == nil {
		t.Fatalf("expected insecure permission warning")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if err := WarnInsecurePerms(path); err != nil {
		t.Fatalf("WarnInsecurePerms secure file: %v", err)
	}
	if err := WarnInsecurePerms(filepath.Join(t.TempDir(), "missing.yaml")); err != nil {
		t.Fatalf("missing file should not warn: %v", err)
	}
	if err := WarnInsecurePerms(""); err != nil {
		t.Fatalf("empty path should not warn: %v", err)
	}
}
