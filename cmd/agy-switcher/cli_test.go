package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fog_hua/agy-switcher/internal/core"
	"github.com/fog_hua/agy-switcher/internal/platform"
)

func TestParseCommand(t *testing.T) {
	cases := []struct {
		args    []string
		want    CommandKind
		wantErr bool
	}{
		{nil, CmdList, false},
		{[]string{"list"}, CmdList, false},
		{[]string{"help"}, CmdHelp, false},
		{[]string{"--help"}, CmdHelp, false},
		{[]string{"save"}, CmdSave, false},
		{[]string{"save", "--", "-work"}, CmdSave, false},
		{[]string{"add", "Work"}, CmdAdd, false},
		{[]string{"switch", "1"}, CmdSwitch, false},
		{[]string{"rename", "1", "NewName"}, CmdRename, false},
		{[]string{"rm", "1"}, CmdRemove, false},
		{[]string{"export", "-f", "/tmp/a.agy", "1"}, CmdExport, false},
		{[]string{"import", "--replace", "/tmp/a.agy"}, CmdImport, false},
		{[]string{"back"}, CmdBack, false},
		{[]string{"undo"}, CmdBack, false},
		{[]string{"recover"}, CmdRecover, false},
		{[]string{"unknown"}, 0, true},
		{[]string{"switch"}, 0, true},
		{[]string{"save", "-x"}, 0, true},
	}
	for _, tc := range cases {
		cmd, err := ParseCommand(tc.args)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseCommand(%v): expected error", tc.args)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseCommand(%v): unexpected error: %v", tc.args, err)
			continue
		}
		if cmd.Kind != tc.want {
			t.Errorf("ParseCommand(%v): got %v, want %v", tc.args, cmd.Kind, tc.want)
		}
	}
}

func TestResolveAccountPrecedence(t *testing.T) {
	id1, _ := core.NewUUID()
	id2, _ := core.NewUUID()
	accounts := []core.AccountSummary{
		{ID: id1, Name: "2", SavedAt: time.Now()},
		{ID: id2, Name: "Work", SavedAt: time.Now()},
	}

	// Exact name "2" beats 1-based index 2
	got, err := ResolveAccount("2", accounts)
	if err != nil || got.ID != id1 {
		t.Fatalf("expected exact name '2' to win, got (%+v, %v)", got, err)
	}
	// UUID lookup (case-insensitive)
	got, err = ResolveAccount(strings.ToLower(id2), accounts)
	if err != nil || got.ID != id2 {
		t.Fatalf("expected UUID lookup to match id2, got (%+v, %v)", got, err)
	}
	// Index 1
	got, err = ResolveAccount("1", accounts)
	if err != nil || got.ID != id1 {
		t.Fatalf("expected index 1 to match id1, got (%+v, %v)", got, err)
	}
	// Out of range
	if _, err := ResolveAccount("3", accounts); err == nil {
		t.Fatalf("expected out-of-range error")
	}
}

func TestCLIExecutorEndToEnd(t *testing.T) {
	tmp := t.TempDir()
	fallbackPath := filepath.Join(tmp, "jetski-standalone-oauth-token")
	dataDir := filepath.Join(tmp, "data")
	exportPath := filepath.Join(tmp, "backup.agy")

	fb := platform.NewFallbackCredentialFile(fallbackPath)
	c1 := []byte(`{"id_token_email":"alice@example.com","token":{"access_token":"a1","refresh_token":"r1"}}`)
	c2 := []byte(`{"id_token_email":"bob@example.com","token":{"access_token":"a2","refresh_token":"r2"}}`)
	if err := fb.Write(c1); err != nil {
		t.Fatalf("seed c1: %v", err)
	}

	lifecycle := &platform.LinuxLifecycle{
		ScanFunc: func() []platform.ProcessInfo { return nil },
	}
	engine := core.NewSwitcherEngine(
		fb,
		platform.NewFileVaultStore(dataDir),
		lifecycle,
		platform.NewFileLock(dataDir),
	)
	exec := NewCLIExecutor(engine, nil)
	exec.ReadPassphrase = func(platform.PassphrasePrompt) (string, error) {
		return "test-passphrase-123", nil
	}

	ctx := context.Background()

	out, err := exec.Run(ctx, CLICommand{Kind: CmdSave, Name: "Alice"})
	if err != nil || !strings.Contains(out, "Alice") {
		t.Fatalf("save Alice: out=%q err=%v", out, err)
	}

	_ = fb.Write(c2)
	out, err = exec.Run(ctx, CLICommand{Kind: CmdSave, Name: "Bob"})
	if err != nil || !strings.Contains(out, "Bob") {
		t.Fatalf("save Bob: out=%q err=%v", out, err)
	}

	out, err = exec.Run(ctx, CLICommand{Kind: CmdSwitch, Target: "1"})
	if err != nil || !strings.Contains(out, "Alice") {
		t.Fatalf("switch 1: out=%q err=%v", out, err)
	}

	out, err = exec.Run(ctx, CLICommand{Kind: CmdBack})
	if err != nil || !strings.Contains(out, "Bob") {
		t.Fatalf("back: out=%q err=%v", out, err)
	}

	out, err = exec.Run(ctx, CLICommand{Kind: CmdExport, Path: exportPath})
	if err != nil || !strings.Contains(out, "已加密导出 2 个账号") {
		t.Fatalf("export: out=%q err=%v", out, err)
	}

	out, err = exec.Run(ctx, CLICommand{Kind: CmdImport, Path: exportPath, ConflictPolicy: core.ImportConflictSkip})
	if err != nil || !strings.Contains(out, "跳过 2 个已有账号") {
		t.Fatalf("import: out=%q err=%v", out, err)
	}
}
