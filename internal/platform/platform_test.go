package platform

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fog_hua/agy-switcher/internal/core"
)

func TestFallbackCredentialFileSafety(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "jetski-standalone-oauth-token")
	store := NewFallbackCredentialFile(path)

	// Missing file -> nil, nil
	data, err := store.Read()
	if err != nil || data != nil {
		t.Fatalf("expected nil on missing file, got (%v, %v)", data, err)
	}

	payload := []byte(`{"token":{"access_token":"a","refresh_token":"r"}}`)
	if err := store.Write(payload); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat failed: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
	}

	readBack, err := store.Read()
	if err != nil || !bytes.Equal(readBack, payload) {
		t.Fatalf("Read mismatch: got %q, err %v", readBack, err)
	}

	// Delete
	if err := store.Write(nil); err != nil {
		t.Fatalf("Write(nil) failed: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected file removed")
	}

	// Symlink rejection
	realFile := filepath.Join(dir, "other")
	_ = os.WriteFile(realFile, payload, 0o600)
	_ = os.Symlink(realFile, path)
	if _, err := store.Read(); err == nil {
		t.Fatalf("expected symlink read to be rejected")
	}
	if err := store.Write(payload); err == nil {
		t.Fatalf("expected symlink write to be rejected")
	}
}

func TestFileVaultStoreAndLock(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vault-data")
	vs := NewFileVaultStore(dir)

	v, err := vs.Load()
	if err != nil || v.Version != 1 || len(v.Accounts) != 0 {
		t.Fatalf("expected empty v1 vault, got (%+v, %v)", v, err)
	}

	id, _ := core.NewUUID()
	v.Accounts = append(v.Accounts, core.SavedAccount{
		ID:         id,
		Name:       "Work",
		SavedAt:    time.Now().UTC().Truncate(time.Second),
		Credential: []byte(`{"id_token_email":"w@example.com","token":{"access_token":"a","refresh_token":"r"}}`),
	})
	if err := vs.Save(v); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	loaded, err := vs.Load()
	if err != nil || !loaded.Equal(v) {
		t.Fatalf("Load mismatch: err=%v", err)
	}

	// FileLock mutual exclusion
	l1 := NewFileLock(dir)
	l2 := NewFileLock(dir)
	if err := l1.Acquire(); err != nil {
		t.Fatalf("l1.Acquire: %v", err)
	}
	if err := l2.Acquire(); err == nil {
		t.Fatalf("expected l2.Acquire to fail while l1 holds lock")
	}
	l1.Release()
	if err := l2.Acquire(); err != nil {
		t.Fatalf("l2.Acquire after release: %v", err)
	}
	l2.Release()
}

func TestExportFileStoreSafety(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "accounts.agy")
	data := []byte(`{"format":"agy-switcher-export-v1"}`)

	if err := PreflightExportWrite(dst, false); err != nil {
		t.Fatalf("PreflightExportWrite new: %v", err)
	}
	if err := WriteExportFile(data, dst, false); err != nil {
		t.Fatalf("WriteExportFile: %v", err)
	}
	// Existing file without --force must fail
	if err := PreflightExportWrite(dst, false); err == nil {
		t.Fatalf("expected error without overwrite")
	}
	// With --force succeeds
	if err := WriteExportFile(data, dst, true); err != nil {
		t.Fatalf("WriteExportFile overwrite: %v", err)
	}
	got, err := ReadExportFile(dst)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("ReadExportFile mismatch: %v", err)
	}

	// Symlink destination rejected
	link := filepath.Join(dir, "link.agy")
	_ = os.Symlink(dst, link)
	if err := PreflightExportWrite(link, true); err == nil {
		t.Fatalf("expected symlink export destination rejected")
	}
}

func TestClassifyLinuxProcessAndFormatting(t *testing.T) {
	if _, ok := classifyLinuxProcess("/usr/local/bin/agy-switcher", []string{"agy-switcher", "list"}, ""); ok {
		t.Fatalf("agy-switcher must never match itself")
	}
	if kind, ok := classifyLinuxProcess("/home/user/.local/bin/agy", []string{"agy"}, ""); !ok || kind != ProcessKindCLI {
		t.Fatalf("expected agy CLI match, got (%v, %v)", kind, ok)
	}
	if kind, ok := classifyLinuxProcess("/opt/antigravity/language_server_linux_x64", []string{"language_server_linux_x64", "--antigravity"}, ""); !ok || kind != ProcessKindLanguageServer {
		t.Fatalf("expected language_server match, got (%v, %v)", kind, ok)
	}

	msg := FormatBlockingMessage([]ProcessInfo{
		{PID: 1234, Path: "/home/user/.local/bin/agy", Kind: ProcessKindCLI, Origin: "由 bash 启动"},
	}, true)
	if !strings.Contains(msg, "PID 1234") || !strings.Contains(msg, "kill 1234") {
		t.Fatalf("unexpected blocking message: %s", msg)
	}
}

func TestKeyringUnavailableMatching(t *testing.T) {
	lockedErr := errors.New("failed to unlock correct collection '/org/freedesktop/secrets/aliases/default'")
	if !isKeyringUnavailable(lockedErr) {
		t.Fatalf("expected locked Secret Service collection error to be treated as unavailable")
	}
	if isKeyringUnavailable(errors.New("permission denied")) {
		t.Fatalf("unexpectedly treated unrelated error as unavailable")
	}
}

func TestMultiFileCredentialStore(t *testing.T) {
	tmp := t.TempDir()
	cliPath := filepath.Join(tmp, "antigravity-cli", "antigravity-oauth-token")
	idePath := filepath.Join(tmp, "antigravity", "antigravity-oauth-token")
	jetskiPath := filepath.Join(tmp, "jetski-standalone-oauth-token")

	// Pre-create antigravity-cli dir and tmp root (jetski parent), but NOT ide dir.
	_ = os.MkdirAll(filepath.Dir(cliPath), 0o700)

	store := NewMultiFileCredentialStore(cliPath, idePath, jetskiPath)
	c1 := []byte(`{"id_token_email":"alice@example.com","token":{"access_token":"a1","refresh_token":"r1"}}`)
	c2 := []byte(`{"id_token_email":"bob@example.com","token":{"access_token":"a2","refresh_token":"r2"}}`)

	if err := store.Write(c1); err != nil {
		t.Fatalf("Write c1: %v", err)
	}
	got, err := store.Read()
	if err != nil || !bytes.Equal(got, c1) {
		t.Fatalf("Read c1 mismatch: got=%q err=%v", got, err)
	}
	// jetskiPath parent exists -> mirrored; idePath parent does not exist -> not created
	if _, err := os.Stat(jetskiPath); err != nil {
		t.Fatalf("expected jetskiPath mirrored: %v", err)
	}
	if _, err := os.Stat(idePath); !os.IsNotExist(err) {
		t.Fatalf("expected idePath not created when parent dir absent")
	}

	// Conflicting account in jetskiPath must error on Read
	_ = os.WriteFile(jetskiPath, c2, 0o600)
	if _, err := store.Read(); err == nil {
		t.Fatalf("expected mismatch error when two token files contain different accounts")
	}

	// Write(nil) clears all files
	if err := store.Write(nil); err != nil {
		t.Fatalf("Write(nil): %v", err)
	}
	if _, err := os.Stat(cliPath); !os.IsNotExist(err) {
		t.Fatalf("expected cliPath removed")
	}
	if _, err := os.Stat(jetskiPath); !os.IsNotExist(err) {
		t.Fatalf("expected jetskiPath removed")
	}
}
