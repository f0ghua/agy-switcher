package core

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	// MaxSavedAccounts is the maximum number of accounts stored in a vault or export bundle.
	MaxSavedAccounts = 50
	// MaxAccountNameLen is the maximum rune length of an account name.
	MaxAccountNameLen = 80
	// appleReferenceEpochOffset is seconds between 1970-01-01T00:00:00Z and 2001-01-01T00:00:00Z.
	appleReferenceEpochOffset = 978307200.0
)

// SwitcherError is a user-facing domain error.
type SwitcherError struct {
	Message string
}

func (e *SwitcherError) Error() string {
	return e.Message
}

// NewError creates a new SwitcherError.
func NewError(msg string) error {
	return &SwitcherError{Message: msg}
}

// IsSwitcherError checks whether err is a SwitcherError.
func IsSwitcherError(err error) bool {
	var se *SwitcherError
	return errors.As(err, &se)
}

// SwiftDate serializes as Apple reference time (seconds since 2001-01-01T00:00:00Z)
// so export bundles remain wire-compatible with ParsifalC/agy-switcher (Swift).
type SwiftDate struct {
	time.Time
}

// MarshalJSON encodes as float64 seconds since 2001-01-01T00:00:00Z.
func (d SwiftDate) MarshalJSON() ([]byte, error) {
	secs := float64(d.Time.UTC().UnixNano())/1e9 - appleReferenceEpochOffset
	return json.Marshal(secs)
}

// UnmarshalJSON accepts either Apple reference time float64 or an RFC3339 string.
func (d *SwiftDate) UnmarshalJSON(data []byte) error {
	var secs float64
	if err := json.Unmarshal(data, &secs); err == nil {
		if math.IsNaN(secs) || math.IsInf(secs, 0) {
			return fmt.Errorf("invalid timestamp")
		}
		unixSecs := secs + appleReferenceEpochOffset
		secPart, frac := math.Modf(unixSecs)
		d.Time = time.Unix(int64(secPart), int64(math.Round(frac*1e9))).UTC()
		return nil
	}
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		t, err := time.Parse(time.RFC3339Nano, str)
		if err != nil {
			return err
		}
		d.Time = t.UTC()
		return nil
	}
	return fmt.Errorf("invalid date format")
}

// NewUUID generates a random RFC 4122 version 4 UUID in uppercase canonical format.
func NewUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return strings.ToUpper(fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]),
		hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]),
		hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16]),
	)), nil
}

// NormalizeUUID validates and normalizes a UUID string to uppercase canonical form.
func NormalizeUUID(s string) (string, bool) {
	if len(s) != 36 {
		return "", false
	}
	if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return "", false
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return "", false
		}
	}
	return strings.ToUpper(s), true
}

// AccountSummary is the public metadata for a saved account.
type AccountSummary struct {
	ID      string
	Name    string
	SavedAt time.Time
}

// SwitcherStatus describes the current state of the vault and live credentials.
type SwitcherStatus struct {
	Accounts         []AccountSummary
	CurrentAccountID string
	CurrentLabel     string
	CanUndo          bool
	PendingRecovery  bool
	AppVersion       string
}

// AddPreparationResult describes the result of preparing a clean local sign-in.
type AddPreparationResult struct {
	AlreadySignedOut     bool
	AutoSavedAccountName string
	PreservedAccountName string
}

// AddAccountResult describes the final outcome of an `add` operation.
type AddAccountResult struct {
	Preparation              AddPreparationResult
	SavedAccountName         string
	RefreshedExistingAccount bool
	IgnoredRequestedName     string
}

// RenameAccountResult describes the outcome of renaming an account.
type RenameAccountResult struct {
	AccountID string
	OldName   string
	NewName   string
}

// RemoveAccountResult describes the outcome of removing an account.
type RemoveAccountResult struct {
	AccountID   string
	RemovedName string
	ClearedUndo bool
}

// ExportedAccount is one account inside an encrypted export payload.
type ExportedAccount struct {
	Credential []byte    `json:"credential"`
	Name       string    `json:"name"`
	SavedAt    SwiftDate `json:"savedAt"`
}

// ExportPayload is the plaintext payload sealed inside an encrypted export bundle.
type ExportPayload struct {
	Accounts   []ExportedAccount `json:"accounts"`
	ExportedAt SwiftDate         `json:"exportedAt"`
	Version    int               `json:"version"`
}

// ImportConflictPolicy controls what happens when an imported identity already exists locally.
type ImportConflictPolicy int

const (
	ImportConflictSkip ImportConflictPolicy = iota
	ImportConflictReplace
)

// ExportAccountsResult is returned by SwitcherEngine.ExportAccounts.
type ExportAccountsResult struct {
	AccountNames []string
	BundleData   []byte
}

// ImportAction describes how an individual imported account was handled.
type ImportAction int

const (
	ImportActionAdded ImportAction = iota
	ImportActionReplaced
	ImportActionSkipped
)

// ImportedAccountChange records one account processed during import.
type ImportedAccountChange struct {
	OriginalName string
	SavedName    string
	Action       ImportAction
}

// ImportAccountsResult summarizes an import operation.
type ImportAccountsResult struct {
	Changes []ImportedAccountChange
}

func (r ImportAccountsResult) AddedCount() int {
	n := 0
	for _, c := range r.Changes {
		if c.Action == ImportActionAdded {
			n++
		}
	}
	return n
}

func (r ImportAccountsResult) ReplacedCount() int {
	n := 0
	for _, c := range r.Changes {
		if c.Action == ImportActionReplaced {
			n++
		}
	}
	return n
}

func (r ImportAccountsResult) SkippedCount() int {
	n := 0
	for _, c := range r.Changes {
		if c.Action == ImportActionSkipped {
			n++
		}
	}
	return n
}

// SavedAccount represents one persisted account in the local vault.
type SavedAccount struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	SavedAt    time.Time `json:"savedAt"`
	Credential []byte    `json:"credential"`
}

// RestorePoint holds the credential snapshot and optional saved account ID to restore.
type RestorePoint struct {
	Credential []byte `json:"credential,omitempty"`
	AccountID  string `json:"accountID,omitempty"`
}

// Equal reports whether two RestorePoints are identical.
func (a *RestorePoint) Equal(b *RestorePoint) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.AccountID == b.AccountID && bytesEqualOrBothNil(a.Credential, b.Credential)
}

// PendingTransaction is the recovery journal persisted before mutating live credentials.
type PendingTransaction struct {
	Original   RestorePoint `json:"original"`
	WasRunning bool         `json:"wasRunning"`
}

// Equal reports whether two PendingTransactions are identical.
func (a *PendingTransaction) Equal(b *PendingTransaction) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.WasRunning == b.WasRunning && a.Original.Equal(&b.Original)
}

// Vault is the atomic local account store.
type Vault struct {
	Version  int                 `json:"version"`
	Accounts []SavedAccount      `json:"accounts"`
	Undo     *RestorePoint       `json:"undo,omitempty"`
	Pending  *PendingTransaction `json:"pending,omitempty"`
}

// NewVault creates an empty version-1 Vault.
func NewVault() Vault {
	return Vault{
		Version:  1,
		Accounts: []SavedAccount{},
	}
}

// Clone returns a deep copy of Vault.
func (v Vault) Clone() Vault {
	out := Vault{
		Version:  v.Version,
		Accounts: make([]SavedAccount, len(v.Accounts)),
	}
	for i, a := range v.Accounts {
		cp := a
		if a.Credential != nil {
			cp.Credential = append([]byte(nil), a.Credential...)
		}
		out.Accounts[i] = cp
	}
	if v.Undo != nil {
		u := *v.Undo
		if u.Credential != nil {
			u.Credential = append([]byte(nil), u.Credential...)
		}
		out.Undo = &u
	}
	if v.Pending != nil {
		p := *v.Pending
		if p.Original.Credential != nil {
			p.Original.Credential = append([]byte(nil), p.Original.Credential...)
		}
		out.Pending = &p
	}
	return out
}

// Equal reports whether two Vaults are deeply equal.
func (v Vault) Equal(other Vault) bool {
	if v.Version != other.Version || len(v.Accounts) != len(other.Accounts) {
		return false
	}
	for i := range v.Accounts {
		a, b := v.Accounts[i], other.Accounts[i]
		if a.ID != b.ID || a.Name != b.Name || !a.SavedAt.Equal(b.SavedAt) || !bytesEqualOrBothNil(a.Credential, b.Credential) {
			return false
		}
	}
	return v.Undo.Equal(other.Undo) && v.Pending.Equal(other.Pending)
}

func bytesEqualOrBothNil(a, b []byte) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// CredentialStore reads and writes the live Antigravity credential snapshot.
type CredentialStore interface {
	Read() ([]byte, error)
	// Write stores value; nil means signed out (delete credentials).
	Write(value []byte) error
}

// VaultStore persists the local Vault atomically.
type VaultStore interface {
	Load() (Vault, error)
	Save(vault Vault) error
}

// AppLifecycle coordinates stopping, checking, and relaunching Antigravity / agy processes.
type AppLifecycle interface {
	Version() (string, error)
	IsRunning(ctx context.Context) (bool, error)
	Stop(ctx context.Context) error
	Start(ctx context.Context) error
	AssertStopped(ctx context.Context) error
}

// OperationLock provides cross-process mutual exclusion.
type OperationLock interface {
	Acquire() error
	Release()
}
