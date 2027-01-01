package secrets

import (
	"os"
	"path/filepath"
	"testing"

	"pw/internal/config"
	"pw/internal/filehandler"
)

// A fake age that stores data as is, so these tests need no keys.
func newDecryptCommandManager(t *testing.T, command ...string) *SecretManager {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "age"), []byte("#!/bin/sh\ncat\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".pw.yml"), []byte("recipients:\n  - age1fake\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := &config.ConfigType{
		RootDir:        root,
		DataDir:        filepath.Join(root, "vault"),
		EnvSuffix:      ".age",
		IndexFile:      filepath.Join(root, "vault", "index.dat.age"),
		ConfigFile:     ".pw.yml",
		DecryptCommand: command,
	}
	fh := filehandler.NewFileHandler(root, false)
	return NewSecretManager(cfg, config.NewUserConfig(cfg, fh), fh)
}

func TestDecryptCommand(t *testing.T) {
	sm := newDecryptCommandManager(t, "sed", "s/cipher/plain/")
	got, err := sm.DecryptData("cipher text")
	if err != nil {
		t.Fatal(err)
	}
	if got != "plain text" {
		t.Errorf("got %q, want %q", got, "plain text")
	}
}

func TestVerifyDecryptCommand(t *testing.T) {
	if err := newDecryptCommandManager(t, "cat").VerifyIdentities(); err != nil {
		t.Errorf("working command: %v", err)
	}
	if err := newDecryptCommandManager(t, "false").VerifyIdentities(); err == nil {
		t.Error("failing command: expected an error")
	}
	if err := newDecryptCommandManager(t, "echo", "wrong").VerifyIdentities(); err == nil {
		t.Error("wrong output: expected an error")
	}
}
