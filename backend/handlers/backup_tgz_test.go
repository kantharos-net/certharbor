package handlers

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteDirTGZ_UnreadableEntryLeavesNoPartialArchive(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file, so no entry is unreadable")
	}
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(src, "secret.key")
	if err := os.WriteFile(locked, []byte("x"), 0o000); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "out.tgz")

	if err := writeDirTGZ(src, target); err == nil {
		t.Fatal("expected an error for an unreadable entry")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("a partial archive must not remain, stat err = %v", err)
	}
}
