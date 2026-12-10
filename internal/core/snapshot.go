package core

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
)

const (
	// MaximumCredentialItemSize is the maximum allowed size (128 KiB) for a single credential store item.
	MaximumCredentialItemSize = 128 * 1024

	snapshotPrefix = "agy-switcher-credential-snapshot-v1\n"
	keyringPrefix  = "go-keyring-base64:"
)

var errInvalidSnapshot = NewError("登录凭据快照损坏或版本不兼容，已停止操作并保留原数据。")

// CredentialSnapshot losslessly journals both Antigravity credential locations
// (OS keyring and fallback file ~/.gemini/jetski-standalone-oauth-token).
type CredentialSnapshot struct {
	Keychain []byte
	Fallback []byte
}

type snapshotEnvelope struct {
	Fallback []byte `json:"fallback,omitempty"`
	Keychain []byte `json:"keychain,omitempty"`
}

// IsSnapshot reports whether data uses the v1 multi-store snapshot envelope format.
func IsSnapshot(data []byte) bool {
	return bytes.HasPrefix(data, []byte(snapshotPrefix))
}

// ParseCredentialSnapshot decodes either a v1 snapshot envelope or a legacy single-store credential.
func ParseCredentialSnapshot(data []byte) (CredentialSnapshot, error) {
	if IsSnapshot(data) {
		if len(data) > 4*MaximumCredentialItemSize {
			return CredentialSnapshot{}, errInvalidSnapshot
		}
		var env snapshotEnvelope
		if err := json.Unmarshal(data[len(snapshotPrefix):], &env); err != nil {
			return CredentialSnapshot{}, errInvalidSnapshot
		}
		snap := CredentialSnapshot{
			Keychain: env.Keychain,
			Fallback: env.Fallback,
		}
		reencoded, err := snap.Encoded()
		if err != nil || !bytes.Equal(reencoded, data) {
			return CredentialSnapshot{}, errInvalidSnapshot
		}
		return snap, nil
	}
	if err := checkItemSize(data); err != nil {
		return CredentialSnapshot{}, err
	}
	fallbackJSON, err := KeychainJSON(data)
	if err != nil {
		return CredentialSnapshot{}, err
	}
	return CredentialSnapshot{
		Keychain: append([]byte(nil), data...),
		Fallback: fallbackJSON,
	}, nil
}

// Encoded serializes the snapshot using compact form when keychain and fallback match,
// or the canonical v1 envelope otherwise. Returns nil if both stores are absent.
func (s CredentialSnapshot) Encoded() ([]byte, error) {
	if s.Keychain != nil {
		if err := checkItemSize(s.Keychain); err != nil {
			return nil, err
		}
	}
	if s.Fallback != nil {
		if err := checkItemSize(s.Fallback); err != nil {
			return nil, err
		}
	}
	if s.Keychain == nil && s.Fallback == nil {
		return nil, nil
	}
	if s.Keychain != nil && !bytes.HasPrefix(s.Keychain, []byte(snapshotPrefix)) {
		if decoded, err := KeychainJSON(s.Keychain); err == nil && bytes.Equal(s.Fallback, decoded) {
			if hasTok, err := hasToken(s.Keychain); err == nil && hasTok {
				return append([]byte(nil), s.Keychain...), nil
			}
		}
	}
	// Note: encoding/json sorts struct fields by declaration order when keys are already alphabetical:
	// "fallback" before "keychain" matches Swift's JSONEncoder [.sortedKeys].
	env := snapshotEnvelope{
		Fallback: s.Fallback,
		Keychain: s.Keychain,
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, errInvalidSnapshot
	}
	out := make([]byte, 0, len(snapshotPrefix)+len(raw))
	out = append(out, snapshotPrefix...)
	out = append(out, raw...)
	return out, nil
}

// ActiveCredential returns whichever store currently holds a valid token object,
// preferring keychain over fallback (matching Desktop 2.37+ semantics).
func (s CredentialSnapshot) ActiveCredential() ([]byte, error) {
	if s.Keychain != nil {
		ok, err := hasToken(s.Keychain)
		if err != nil {
			return nil, err
		}
		if ok {
			return s.Keychain, nil
		}
	}
	if s.Fallback != nil {
		ok, err := hasToken(s.Fallback)
		if err != nil {
			return nil, err
		}
		if ok {
			return s.Fallback, nil
		}
	}
	return nil, nil
}

// ActiveJSON returns the unwrapped raw JSON bytes of the active credential, or nil if signed out.
func (s CredentialSnapshot) ActiveJSON() ([]byte, error) {
	active, err := s.ActiveCredential()
	if err != nil || active == nil {
		return nil, err
	}
	return KeychainJSON(active)
}

// KeychainJSON unwraps the `go-keyring-base64:` prefix if present and returns raw JSON bytes.
func KeychainJSON(data []byte) ([]byte, error) {
	if err := checkItemSize(data); err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(data, []byte(keyringPrefix)) {
		return data, nil
	}
	encoded := data[len(keyringPrefix):]
	decoded, err := base64.StdEncoding.DecodeString(string(encoded))
	if err != nil {
		return nil, errInvalidSnapshot
	}
	return decoded, nil
}

func checkItemSize(data []byte) error {
	if len(data) > MaximumCredentialItemSize {
		return errInvalidSnapshot
	}
	return nil
}

func hasToken(data []byte) (bool, error) {
	rawJSON, err := KeychainJSON(data)
	if err != nil {
		return false, err
	}
	var root map[string]any
	if err := json.Unmarshal(rawJSON, &root); err != nil || root == nil {
		return false, errInvalidSnapshot
	}
	tok, exists := root["token"]
	return exists && tok != nil, nil
}
