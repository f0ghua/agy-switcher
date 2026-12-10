package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

var errInvalidCredential = NewError("未找到可恢复的 Antigravity 登录凭据。请先在 Antigravity / agy 中登录，再保存当前账号。")

// Credential represents a validated Antigravity OAuth credential identity.
type Credential struct {
	Identity string
	Email    string
}

// InspectCredential inspects a raw snapshot or nil.
// A signed-out snapshot (e.g. metadata-only) returns (nil, nil).
func InspectCredential(raw []byte) (*Credential, error) {
	if raw == nil {
		return nil, nil
	}
	if IsSnapshot(raw) {
		snap, err := ParseCredentialSnapshot(raw)
		if err != nil {
			return nil, err
		}
		active, err := snap.ActiveCredential()
		if err != nil {
			return nil, err
		}
		if active == nil {
			return nil, nil
		}
	}
	c, err := ParseCredential(raw)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// ParseCredential parses and validates a live or saved credential snapshot.
func ParseCredential(raw []byte) (Credential, error) {
	snap, err := ParseCredentialSnapshot(raw)
	if err != nil {
		return Credential{}, err
	}
	active, err := snap.ActiveCredential()
	if err != nil {
		return Credential{}, err
	}
	if len(active) == 0 {
		return Credential{}, errInvalidCredential
	}
	rawJSON, err := KeychainJSON(active)
	if err != nil {
		return Credential{}, err
	}
	var root map[string]any
	if err := json.Unmarshal(rawJSON, &root); err != nil || root == nil {
		return Credential{}, errInvalidCredential
	}
	tokenMap, ok := root["token"].(map[string]any)
	if !ok || tokenMap == nil {
		return Credential{}, errInvalidCredential
	}
	refresh, _ := tokenMap["refresh_token"].(string)
	access, _ := tokenMap["access_token"].(string)
	if refresh == "" || access == "" {
		return Credential{}, errInvalidCredential
	}

	rawEmail, _ := root["id_token_email"].(string)
	email := strings.TrimSpace(rawEmail)
	var identity string
	if email != "" {
		identity = "email:" + strings.ToLower(email)
	} else {
		sum := sha256.Sum256([]byte(refresh))
		identity = "refresh:" + hex.EncodeToString(sum[:])
	}

	// Detect conflicting accounts between OS keyring and fallback file.
	if snap.Keychain != nil && snap.Fallback != nil && !bytes.Equal(snap.Fallback, active) {
		if other, err := ParseCredential(snap.Fallback); err == nil && other.Identity != identity {
			return Credential{}, NewError("Antigravity 的钥匙串与回退文件包含不同账号，无法确定当前登录身份。请确认账号后重试。")
		}
	}

	return Credential{
		Identity: identity,
		Email:    email,
	}, nil
}

// Validate checks vault integrity, uniqueness of IDs and identities, and restore points.
func (v Vault) Validate() (Vault, error) {
	if v.Version != 1 || len(v.Accounts) > MaxSavedAccounts {
		return Vault{}, NewError("账号库版本不兼容或数据损坏，已停止操作并保留原数据。")
	}
	seenIDs := make(map[string]struct{}, len(v.Accounts))
	seenIdentities := make(map[string]struct{}, len(v.Accounts))
	for _, acc := range v.Accounts {
		if _, dup := seenIDs[acc.ID]; dup || acc.ID == "" {
			return Vault{}, NewError("账号库版本不兼容或数据损坏，已停止操作并保留原数据。")
		}
		seenIDs[acc.ID] = struct{}{}

		cred, err := ParseCredential(acc.Credential)
		if err != nil {
			return Vault{}, err
		}
		if _, dup := seenIdentities[cred.Identity]; dup {
			return Vault{}, NewError("账号库存在重复身份，已停止操作并保留原数据。")
		}
		seenIdentities[cred.Identity] = struct{}{}
	}
	if v.Undo != nil {
		if _, err := InspectCredential(v.Undo.Credential); err != nil {
			return Vault{}, err
		}
	}
	if v.Pending != nil {
		if _, err := InspectCredential(v.Pending.Original.Credential); err != nil {
			return Vault{}, err
		}
	}
	return v, nil
}
