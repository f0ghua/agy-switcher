package core

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	ExportFormatVersion   = "agy-switcher-export-v1"
	ExportKDFAlgorithm    = "pbkdf2-hmac-sha256"
	ExportCipherAlgorithm = "aes-256-gcm"
	ExportDefaultIter     = 600_000
	ExportMinIter         = 100_000
	ExportMaxIter         = 5_000_000
	ExportMinPassphrase   = 8
	ExportMaxPassphrase   = 1024
	ExportMaxBundleSize   = 4 * 1024 * 1024
	ExportSaltLen         = 16
	ExportNonceLen        = 12
	ExportTagLen          = 16
	ExportKeyLen          = 32
)

var (
	errInvalidExportFormat  = NewError("导出文件格式不受支持或已损坏。")
	errExportAuthFailed     = NewError("解密失败：口令错误或导出文件已被篡改。")
	errInvalidExportPayload = NewError("导出文件内容损坏或版本不兼容，已停止导入并保留本机数据。")
	errExportCryptoFailure  = NewError("系统加密服务调用失败，请稍后重试。")
)

// Field order matches Swift's JSONEncoder [.sortedKeys].
type exportEnvelope struct {
	Cipher     string `json:"cipher"`
	Ciphertext []byte `json:"ciphertext"`
	Format     string `json:"format"`
	Iterations int    `json:"iterations"`
	KDF        string `json:"kdf"`
	Nonce      []byte `json:"nonce"`
	Salt       []byte `json:"salt"`
	Tag        []byte `json:"tag"`
}

// ValidateExportPassphrase validates a passphrase for creating a new export bundle.
func ValidateExportPassphrase(passphrase string) error {
	runeLen := utf8.RuneCountInString(passphrase)
	if containsNewline(passphrase) || strings.ContainsRune(passphrase, 0) ||
		runeLen < ExportMinPassphrase || runeLen > ExportMaxPassphrase {
		return NewError(fmt.Sprintf("加密口令长度须在 %d 至 %d 个字符之间，且不能包含换行符。", ExportMinPassphrase, ExportMaxPassphrase))
	}
	return nil
}

// ValidateImportPassphrase validates a passphrase for opening an existing export bundle.
func ValidateImportPassphrase(passphrase string) error {
	runeLen := utf8.RuneCountInString(passphrase)
	if passphrase == "" || containsNewline(passphrase) || strings.ContainsRune(passphrase, 0) ||
		runeLen > ExportMaxPassphrase {
		return NewError(fmt.Sprintf("解密口令不能为空，长度不能超过 %d 个字符，且不能包含换行符。", ExportMaxPassphrase))
	}
	return nil
}

// SealExportBundle encrypts payload with a random salt and nonce using PBKDF2-HMAC-SHA256 + AES-256-GCM.
func SealExportBundle(payload ExportPayload, passphrase string) ([]byte, error) {
	if err := ValidateExportPassphrase(passphrase); err != nil {
		return nil, err
	}
	salt := make([]byte, ExportSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, errExportCryptoFailure
	}
	nonce := make([]byte, ExportNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, errExportCryptoFailure
	}
	return sealExportBundleWithParams(payload, passphrase, salt, nonce, ExportDefaultIter)
}

func sealExportBundleWithParams(payload ExportPayload, passphrase string, salt, nonce []byte, iterations int) ([]byte, error) {
	if err := ValidateExportPassphrase(passphrase); err != nil {
		return nil, err
	}
	if err := ValidateExportPayload(payload); err != nil {
		return nil, err
	}
	if len(salt) != ExportSaltLen || len(nonce) != ExportNonceLen ||
		iterations < ExportMinIter || iterations > ExportMaxIter {
		return nil, NewError("导出加密参数无效，已取消导出。")
	}

	plaintext, err := marshalCompactNoEscape(payload)
	if err != nil {
		return nil, errExportCryptoFailure
	}
	defer wipeBytes(plaintext)
	if len(plaintext) == 0 {
		return nil, NewError("导出内容为空，已取消导出。")
	}

	key := pbkdf2SHA256([]byte(passphrase), salt, iterations, ExportKeyLen)
	defer wipeBytes(key)

	aad := exportAAD(iterations, salt, nonce)
	ciphertext, tag, err := encryptAESGCM(plaintext, key, nonce, aad)
	if err != nil {
		return nil, err
	}

	env := exportEnvelope{
		Cipher:     ExportCipherAlgorithm,
		Ciphertext: ciphertext,
		Format:     ExportFormatVersion,
		Iterations: iterations,
		KDF:        ExportKDFAlgorithm,
		Nonce:      nonce,
		Salt:       salt,
		Tag:        tag,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(env); err != nil {
		return nil, errExportCryptoFailure
	}
	encoded := buf.Bytes()
	if len(encoded) > ExportMaxBundleSize {
		return nil, NewError("导出文件过大，超过允许上限（4 MiB）。")
	}
	return encoded, nil
}

// OpenExportBundle decrypts and validates an export bundle.
func OpenExportBundle(data []byte, passphrase string) (ExportPayload, error) {
	if err := ValidateImportPassphrase(passphrase); err != nil {
		return ExportPayload{}, err
	}
	if len(data) == 0 || len(data) > ExportMaxBundleSize {
		return ExportPayload{}, errInvalidExportFormat
	}
	var env exportEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return ExportPayload{}, errInvalidExportFormat
	}
	if env.Format != ExportFormatVersion ||
		env.KDF != ExportKDFAlgorithm ||
		env.Cipher != ExportCipherAlgorithm ||
		env.Iterations < ExportMinIter ||
		env.Iterations > ExportMaxIter ||
		len(env.Salt) != ExportSaltLen ||
		len(env.Nonce) != ExportNonceLen ||
		len(env.Tag) != ExportTagLen ||
		len(env.Ciphertext) == 0 {
		return ExportPayload{}, errInvalidExportFormat
	}

	key := pbkdf2SHA256([]byte(passphrase), env.Salt, env.Iterations, ExportKeyLen)
	defer wipeBytes(key)

	aad := exportAAD(env.Iterations, env.Salt, env.Nonce)
	plaintext, err := decryptAESGCM(env.Ciphertext, env.Tag, key, env.Nonce, aad)
	if err != nil {
		return ExportPayload{}, err
	}
	defer wipeBytes(plaintext)

	var payload ExportPayload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return ExportPayload{}, errInvalidExportPayload
	}
	if err := ValidateExportPayload(payload); err != nil {
		return ExportPayload{}, err
	}
	return payload, nil
}

// ValidateExportPayload checks version, account count, names, credentials, and uniqueness.
func ValidateExportPayload(payload ExportPayload) error {
	if payload.Version != 1 || len(payload.Accounts) == 0 || len(payload.Accounts) > MaxSavedAccounts {
		return errInvalidExportPayload
	}
	seen := make(map[string]struct{}, len(payload.Accounts))
	for _, acc := range payload.Accounts {
		trimmed := strings.TrimSpace(acc.Name)
		if trimmed == "" || trimmed != acc.Name || utf8.RuneCountInString(trimmed) > MaxAccountNameLen ||
			containsNewline(acc.Name) || containsControlChar(acc.Name) {
			return errInvalidExportPayload
		}
		cred, err := ParseCredential(acc.Credential)
		if err != nil {
			return errInvalidExportPayload
		}
		if _, dup := seen[cred.Identity]; dup {
			return errInvalidExportPayload
		}
		seen[cred.Identity] = struct{}{}
	}
	return nil
}

func exportAAD(iterations int, salt, nonce []byte) []byte {
	header := fmt.Sprintf("%s|%s|%d|%s|", ExportFormatVersion, ExportKDFAlgorithm, iterations, ExportCipherAlgorithm)
	aad := make([]byte, 0, len(header)+len(salt)+len(nonce))
	aad = append(aad, header...)
	aad = append(aad, salt...)
	aad = append(aad, nonce...)
	return aad
}

func encryptAESGCM(plaintext, key, nonce, aad []byte) ([]byte, []byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, errExportCryptoFailure
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, errExportCryptoFailure
	}
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	if len(sealed) < ExportTagLen {
		return nil, nil, errExportCryptoFailure
	}
	ctLen := len(sealed) - ExportTagLen
	return sealed[:ctLen], sealed[ctLen:], nil
}

func decryptAESGCM(ciphertext, tag, key, nonce, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errExportCryptoFailure
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errExportCryptoFailure
	}
	combined := make([]byte, 0, len(ciphertext)+len(tag))
	combined = append(combined, ciphertext...)
	combined = append(combined, tag...)
	plaintext, err := gcm.Open(nil, nonce, combined, aad)
	if err != nil {
		return nil, errExportAuthFailed
	}
	return plaintext, nil
}

// pbkdf2SHA256 implements RFC 2898 PBKDF2-HMAC-SHA256 using only the Go standard library.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen

	var buf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf[:], uint32(block))
		prf.Write(buf[:])
		dk = prf.Sum(dk)
		t := dk[len(dk)-hashLen:]
		copy(u, t)

		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = u[:0]
			u = prf.Sum(u)
			for x := range u {
				t[x] ^= u[x]
			}
		}
	}
	return dk[:keyLen]
}

func marshalCompactNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func containsNewline(s string) bool {
	return strings.ContainsAny(s, "\r\n\u0085\u2028\u2029")
}

func containsControlChar(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}
