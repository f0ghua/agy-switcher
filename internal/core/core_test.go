package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func makeCredJSON(email, refresh, access string) []byte {
	obj := map[string]any{
		"token": map[string]any{
			"access_token":  access,
			"refresh_token": refresh,
		},
	}
	if email != "" {
		obj["id_token_email"] = email
	}
	b, _ := json.Marshal(obj)
	return b
}

func makeKeyringBlob(rawJSON []byte) []byte {
	return []byte("go-keyring-base64:" + base64.StdEncoding.EncodeToString(rawJSON))
}

type memCredStore struct {
	mu         sync.Mutex
	data       []byte
	readErr    error
	writeErr   error
	corruptOnW bool
}

func (m *memCredStore) Read() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.readErr != nil {
		return nil, m.readErr
	}
	if m.data == nil {
		return nil, nil
	}
	return append([]byte(nil), m.data...), nil
}

func (m *memCredStore) Write(v []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.writeErr != nil {
		return m.writeErr
	}
	if v == nil {
		m.data = nil
		return nil
	}
	if m.corruptOnW {
		m.data = []byte("corrupted")
		return nil
	}
	m.data = append([]byte(nil), v...)
	return nil
}

type memVaultStore struct {
	vault   Vault
	saveErr error
}

func newMemVaultStore() *memVaultStore {
	return &memVaultStore{vault: NewVault()}
}

func (m *memVaultStore) Load() (Vault, error) {
	return m.vault.Clone(), nil
}

func (m *memVaultStore) Save(v Vault) error {
	if m.saveErr != nil {
		return m.saveErr
	}
	m.vault = v.Clone()
	return nil
}

type mockApp struct {
	running  bool
	stopErr  error
	startErr error
	ver      string
}

func (a *mockApp) Version() (string, error) {
	if a.ver == "" {
		return "agy-cli (test)", nil
	}
	return a.ver, nil
}
func (a *mockApp) IsRunning(context.Context) (bool, error) { return a.running, nil }
func (a *mockApp) Stop(context.Context) error {
	if a.stopErr != nil {
		return a.stopErr
	}
	a.running = false
	return nil
}
func (a *mockApp) Start(context.Context) error {
	if a.startErr != nil {
		return a.startErr
	}
	a.running = true
	return nil
}
func (a *mockApp) AssertStopped(context.Context) error {
	if a.running {
		return NewError("still running")
	}
	return nil
}

type noopLock struct {
	held bool
}

func (l *noopLock) Acquire() error {
	if l.held {
		return NewError("locked")
	}
	l.held = true
	return nil
}
func (l *noopLock) Release() { l.held = false }

func TestCredentialSnapshotAndParsing(t *testing.T) {
	rawJSON := makeCredJSON("Alice@Example.com", "ref-1", "acc-1")
	kr := makeKeyringBlob(rawJSON)

	// Compact encoding when keychain and fallback match
	snap := CredentialSnapshot{Keychain: kr, Fallback: rawJSON}
	enc, err := snap.Encoded()
	if err != nil {
		t.Fatalf("Encoded failed: %v", err)
	}
	if IsSnapshot(enc) {
		t.Fatalf("expected compact encoding, got envelope")
	}
	if !bytes.Equal(enc, kr) {
		t.Fatalf("compact encoding mismatch")
	}

	cred, err := ParseCredential(enc)
	if err != nil {
		t.Fatalf("ParseCredential failed: %v", err)
	}
	if cred.Identity != "email:alice@example.com" || cred.Email != "Alice@Example.com" {
		t.Fatalf("unexpected credential: %+v", cred)
	}

	// Metadata-only keychain + token in fallback -> v1 envelope
	metaOnly := []byte(`{"meta":"ok"}`)
	snap2 := CredentialSnapshot{Keychain: metaOnly, Fallback: rawJSON}
	enc2, err := snap2.Encoded()
	if err != nil {
		t.Fatalf("Encoded envelope failed: %v", err)
	}
	if !IsSnapshot(enc2) {
		t.Fatalf("expected v1 envelope")
	}
	parsedSnap, err := ParseCredentialSnapshot(enc2)
	if err != nil {
		t.Fatalf("ParseCredentialSnapshot failed: %v", err)
	}
	if !bytes.Equal(parsedSnap.Keychain, metaOnly) || !bytes.Equal(parsedSnap.Fallback, rawJSON) {
		t.Fatalf("roundtrip snapshot mismatch")
	}

	// Conflicting accounts between keychain and fallback must fail
	otherJSON := makeCredJSON("bob@example.com", "ref-2", "acc-2")
	conflictEnc, err := CredentialSnapshot{Keychain: kr, Fallback: otherJSON}.Encoded()
	if err != nil {
		t.Fatalf("encode conflict: %v", err)
	}
	if _, err := ParseCredential(conflictEnc); err == nil {
		t.Fatalf("expected error on conflicting keychain/fallback accounts")
	}

	// Missing email falls back to sha256(refresh_token)
	noEmail := makeCredJSON("", "ref-secret", "acc-secret")
	credNoEmail, err := ParseCredential(noEmail)
	if err != nil {
		t.Fatalf("ParseCredential no email failed: %v", err)
	}
	if !strings.HasPrefix(credNoEmail.Identity, "refresh:") {
		t.Fatalf("expected refresh: prefix, got %q", credNoEmail.Identity)
	}
}

func TestExportBundleRoundtripAndTamperDetection(t *testing.T) {
	c1 := makeCredJSON("user1@example.com", "r1", "a1")
	now := time.Date(2026, 12, 9, 14, 0, 0, 0, time.UTC)
	payload := ExportPayload{
		Version:    1,
		ExportedAt: SwiftDate{Time: now},
		Accounts: []ExportedAccount{
			{Name: "Personal", SavedAt: SwiftDate{Time: now}, Credential: c1},
		},
	}

	salt := bytes.Repeat([]byte{0x11}, ExportSaltLen)
	nonce := bytes.Repeat([]byte{0x22}, ExportNonceLen)
	// Use minimum iterations (100,000) in unit test for speed.
	bundle, err := sealExportBundleWithParams(payload, "correct-horse-battery", salt, nonce, ExportMinIter)
	if err != nil {
		t.Fatalf("seal failed: %v", err)
	}

	opened, err := OpenExportBundle(bundle, "correct-horse-battery")
	if err != nil {
		t.Fatalf("open failed: %v", err)
	}
	if len(opened.Accounts) != 1 || opened.Accounts[0].Name != "Personal" || !bytes.Equal(opened.Accounts[0].Credential, c1) {
		t.Fatalf("opened payload mismatch: %+v", opened)
	}
	if opened.ExportedAt.Time.Unix() != now.Unix() {
		t.Fatalf("SwiftDate timestamp mismatch: got %v want %v", opened.ExportedAt.Time, now)
	}

	// Wrong passphrase
	if _, err := OpenExportBundle(bundle, "wrong-passphrase"); err == nil {
		t.Fatalf("expected auth error with wrong passphrase")
	}

	// Tampered iterations in envelope must fail AAD check
	tampered := bytes.Replace(bundle, []byte(fmt.Sprintf("%d", ExportMinIter)), []byte("100001"), 1)
	if _, err := OpenExportBundle(tampered, "correct-horse-battery"); err == nil {
		t.Fatalf("expected auth error on tampered iterations")
	}
}

func TestEngineSaveSwitchUndoRenameRemove(t *testing.T) {
	ctx := context.Background()
	c1 := makeCredJSON("one@example.com", "r1", "a1")
	c2 := makeCredJSON("two@example.com", "r2", "a2")

	creds := &memCredStore{data: c1}
	vault := newMemVaultStore()
	app := &mockApp{running: false}
	engine := NewSwitcherEngine(creds, vault, app, &noopLock{})

	if err := engine.SaveCurrent("Personal"); err != nil {
		t.Fatalf("SaveCurrent Personal: %v", err)
	}
	creds.data = c2
	if err := engine.SaveCurrent("Work"); err != nil {
		t.Fatalf("SaveCurrent Work: %v", err)
	}

	st, err := engine.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if len(st.Accounts) != 2 || st.CurrentLabel != "Work" {
		t.Fatalf("unexpected status: %+v", st)
	}

	personalID := st.Accounts[0].ID
	if err := engine.SwitchAccount(ctx, personalID); err != nil {
		t.Fatalf("SwitchAccount: %v", err)
	}
	if !bytes.Equal(creds.data, c1) {
		t.Fatalf("credentials not switched to Personal")
	}

	// Undo back to Work
	if err := engine.Undo(ctx); err != nil {
		t.Fatalf("Undo: %v", err)
	}
	if !bytes.Equal(creds.data, c2) {
		t.Fatalf("credentials not restored to Work")
	}

	// Rename
	ren, err := engine.RenameAccount(personalID, "Primary")
	if err != nil {
		t.Fatalf("RenameAccount: %v", err)
	}
	if ren.OldName != "Personal" || ren.NewName != "Primary" {
		t.Fatalf("unexpected rename result: %+v", ren)
	}

	// Remove (also clears undo pointing to Personal/Primary)
	rem, err := engine.RemoveAccount(personalID)
	if err != nil {
		t.Fatalf("RemoveAccount: %v", err)
	}
	if rem.RemovedName != "Primary" || !rem.ClearedUndo {
		t.Fatalf("unexpected remove result: %+v", rem)
	}
}

func TestEngineRollbackAndRecover(t *testing.T) {
	ctx := context.Background()
	c1 := makeCredJSON("one@example.com", "r1", "a1")
	c2 := makeCredJSON("two@example.com", "r2", "a2")

	creds := &memCredStore{data: c1}
	vault := newMemVaultStore()
	app := &mockApp{running: false}
	engine := NewSwitcherEngine(creds, vault, app, &noopLock{})

	_ = engine.SaveCurrent("One")
	creds.data = c2
	_ = engine.SaveCurrent("Two")
	st, _ := engine.Status()
	oneID := st.Accounts[0].ID

	// Inject failure on Start -> automatic rollback must restore c2
	app.startErr = errors.New("boom start")
	err := engine.SwitchAccount(ctx, oneID)
	if err == nil {
		t.Fatalf("expected SwitchAccount error")
	}
	if !bytes.Equal(creds.data, c2) {
		t.Fatalf("expected automatic rollback to restore c2")
	}
	if vault.vault.Pending != nil {
		t.Fatalf("expected pending journal cleared after automatic rollback")
	}

	// Simulate interrupted switch leaving pending journal on disk
	app.startErr = nil
	vault.vault.Pending = &PendingTransaction{
		Original:   RestorePoint{Credential: c2, AccountID: st.Accounts[1].ID},
		WasRunning: false,
	}
	creds.data = c1

	if err := engine.SaveCurrent("Blocked"); err == nil {
		t.Fatalf("expected SaveCurrent to fail while pending recovery exists")
	}
	if err := engine.Recover(ctx); err != nil {
		t.Fatalf("Recover failed: %v", err)
	}
	if !bytes.Equal(creds.data, c2) || vault.vault.Pending != nil {
		t.Fatalf("Recover did not restore c2 and clear pending")
	}
}

func TestEngineAddAccountNonRevoking(t *testing.T) {
	ctx := context.Background()
	c1 := makeCredJSON("first@example.com", "r1", "a1")
	c2 := makeCredJSON("second@example.com", "r2", "a2")

	creds := &memCredStore{data: c1}
	vault := newMemVaultStore()
	app := &mockApp{running: false}
	engine := NewSwitcherEngine(creds, vault, app, &noopLock{})

	res, err := engine.AddAccount(ctx, "Second", 2*time.Second, 10*time.Millisecond, func(prep AddPreparationResult) {
		if prep.AutoSavedAccountName != "first@example.com" {
			t.Errorf("expected auto-saved first@example.com, got %q", prep.AutoSavedAccountName)
		}
		if creds.data != nil {
			t.Errorf("expected local credentials cleared during add")
		}
		// Simulate user completing login in another terminal
		go func() {
			time.Sleep(25 * time.Millisecond)
			_ = creds.Write(c2)
		}()
	})
	if err != nil {
		t.Fatalf("AddAccount failed: %v", err)
	}
	if res.SavedAccountName != "Second" || res.RefreshedExistingAccount {
		t.Fatalf("unexpected AddAccount result: %+v", res)
	}
	st, _ := engine.Status()
	if len(st.Accounts) != 2 || st.CurrentLabel != "Second" {
		t.Fatalf("unexpected status after add: %+v", st)
	}
}

func TestEngineExportImportPolicies(t *testing.T) {
	c1 := makeCredJSON("a@example.com", "r1", "a1")
	c1Updated := makeCredJSON("a@example.com", "r1-new", "a1-new")
	c2 := makeCredJSON("b@example.com", "r2", "a2")

	// Source vault
	srcCreds := &memCredStore{data: c1Updated}
	srcVault := newMemVaultStore()
	srcEngine := NewSwitcherEngine(srcCreds, srcVault, &mockApp{}, &noopLock{})
	_ = srcEngine.SaveCurrent("SharedName")
	srcCreds.data = c2
	_ = srcEngine.SaveCurrent("Second")

	exp, err := srcEngine.ExportAccounts(nil, "strong-passphrase")
	if err != nil {
		t.Fatalf("ExportAccounts: %v", err)
	}

	// Destination vault already has c1 under name "SharedName"
	dstCreds := &memCredStore{data: c1}
	dstVault := newMemVaultStore()
	dstEngine := NewSwitcherEngine(dstCreds, dstVault, &mockApp{}, &noopLock{})
	_ = dstEngine.SaveCurrent("SharedName")

	// Skip policy
	impSkip, err := dstEngine.ImportAccounts(exp.BundleData, "strong-passphrase", ImportConflictSkip)
	if err != nil {
		t.Fatalf("ImportAccounts skip: %v", err)
	}
	if impSkip.AddedCount() != 1 || impSkip.SkippedCount() != 1 || impSkip.ReplacedCount() != 0 {
		t.Fatalf("unexpected skip summary: %+v", impSkip.Changes)
	}

	// Replace policy
	impRep, err := dstEngine.ImportAccounts(exp.BundleData, "strong-passphrase", ImportConflictReplace)
	if err != nil {
		t.Fatalf("ImportAccounts replace: %v", err)
	}
	if impRep.ReplacedCount() != 2 {
		t.Fatalf("expected 2 replaced, got %+v", impRep.Changes)
	}
}
