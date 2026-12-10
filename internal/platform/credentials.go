package platform

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/fog_hua/agy-switcher/internal/core"
	"github.com/zalando/go-keyring"
	"golang.org/x/sys/unix"
)

const (
	KeyringService = "gemini"
	KeyringAccount = "antigravity"
)

// SecretServiceStore reads and writes Antigravity's OS keyring item on Linux
// via Freedesktop Secret Service (D-Bus), gracefully degrading on headless systems
// where Secret Service is unavailable.
type SecretServiceStore struct {
	Service string
	Account string
}

// NewSecretServiceStore returns a SecretServiceStore for Antigravity's default keyring entry.
func NewSecretServiceStore() *SecretServiceStore {
	return &SecretServiceStore{
		Service: KeyringService,
		Account: KeyringAccount,
	}
}

// Read reads the credential from Linux Secret Service.
// Returns (nil, nil) if the item is not found or Secret Service is unavailable (headless Linux).
func (s *SecretServiceStore) Read() ([]byte, error) {
	val, err := keyring.Get(s.Service, s.Account)
	if err != nil {
		if errors.Is(err, keyring.ErrNotFound) || isKeyringUnavailable(err) {
			return nil, nil
		}
		return nil, core.NewError("无法读取 Linux 钥匙串（Secret Service）中的 Antigravity 凭据：" + err.Error())
	}
	if len(val) > core.MaximumCredentialItemSize {
		return nil, core.NewError("钥匙串中的登录凭据过大或已损坏。")
	}
	return []byte(val), nil
}

// Write writes or deletes the credential in Linux Secret Service.
// If Secret Service is unavailable (headless Linux), Write is a no-op so the fallback file remains authoritative.
func (s *SecretServiceStore) Write(value []byte) error {
	if value == nil {
		err := keyring.Delete(s.Service, s.Account)
		if err != nil && !errors.Is(err, keyring.ErrNotFound) && !isKeyringUnavailable(err) {
			return core.NewError("无法清除 Linux 钥匙串（Secret Service）中的 Antigravity 凭据：" + err.Error())
		}
		return nil
	}
	if len(value) > core.MaximumCredentialItemSize {
		return core.NewError("登录凭据过大，无法写入钥匙串。")
	}
	err := keyring.Set(s.Service, s.Account, string(value))
	if err != nil {
		if isKeyringUnavailable(err) {
			return nil
		}
		return core.NewError("无法写入 Linux 钥匙串（Secret Service）中的 Antigravity 凭据：" + err.Error())
	}
	return nil
}

func isKeyringUnavailable(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "dbus") ||
		strings.Contains(msg, "org.freedesktop.secrets") ||
		strings.Contains(msg, "failed to unlock") ||
		strings.Contains(msg, "secret service") ||
		strings.Contains(msg, "collection") ||
		strings.Contains(msg, "locked") ||
		strings.Contains(msg, "no such file or directory") ||
		strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "autolaunch") ||
		strings.Contains(msg, "cannot spawn") ||
		strings.Contains(msg, "unsupported platform") ||
		strings.Contains(msg, "timeout")
}

// FallbackCredentialFile safely reads and atomically writes ~/.gemini/jetski-standalone-oauth-token.
type FallbackCredentialFile struct {
	Path string
}

// NewFallbackCredentialFile creates a FallbackCredentialFile at the given path.
func NewFallbackCredentialFile(path string) *FallbackCredentialFile {
	return &FallbackCredentialFile{Path: path}
}

var errFallbackIO = core.NewError("无法安全读写 Antigravity 的登录回退文件。请检查 ~/.gemini 的权限和文件类型后重试。")

// Read safely reads the fallback credential file without following symlinks.
func (f *FallbackCredentialFile) Read() ([]byte, error) {
	dirFD, err := f.openDir(false)
	if err != nil {
		return nil, err
	}
	if dirFD < 0 {
		return nil, nil
	}
	defer unix.Close(dirFD)

	name := filepath.Base(f.Path)
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, nil
		}
		return nil, errFallbackIO
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, errFallbackIO
	}
	if !isOwnedRegularFile(st) || st.Size < 0 || st.Size > core.MaximumCredentialItemSize {
		return nil, errFallbackIO
	}

	return readAllLimited(fd, core.MaximumCredentialItemSize, errFallbackIO)
}

// Write atomically writes value (with mode 0600 and fsync) or removes the file when value == nil.
func (f *FallbackCredentialFile) Write(value []byte) error {
	if len(value) > core.MaximumCredentialItemSize {
		return errFallbackIO
	}
	dirFD, err := f.openDir(value != nil)
	if err != nil {
		return err
	}
	if dirFD < 0 {
		return nil
	}
	defer unix.Close(dirFD)

	name := filepath.Base(f.Path)
	if err := f.checkDestination(dirFD, name); err != nil {
		return err
	}

	if value == nil {
		if err := unix.Unlinkat(dirFD, name, 0); err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return nil
			}
			return errFallbackIO
		}
		_ = unix.Fsync(dirFD)
		return nil
	}

	return atomicWriteInDir(dirFD, name, ".agy-switcher-", value, errFallbackIO)
}

func (f *FallbackCredentialFile) openDir(create bool) (int, error) {
	parent := filepath.Dir(f.Path)
	fd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil && errors.Is(err, syscall.ENOENT) {
		if !create {
			return -1, nil
		}
		if mkErr := os.MkdirAll(parent, 0o700); mkErr != nil {
			return -1, errFallbackIO
		}
		fd, err = unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	}
	if err != nil {
		return -1, errFallbackIO
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || int(st.Uid) != os.Getuid() || (st.Mode&unix.S_IFMT) != unix.S_IFDIR {
		unix.Close(fd)
		return -1, errFallbackIO
	}
	return fd, nil
}

func (f *FallbackCredentialFile) checkDestination(dirFD int, name string) error {
	var st unix.Stat_t
	err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return errFallbackIO
	}
	if !isOwnedRegularFile(st) {
		return errFallbackIO
	}
	return nil
}

// MultiFileCredentialStore manages Antigravity's Linux OAuth token files:
//   - ~/.gemini/antigravity-cli/antigravity-oauth-token (agy CLI)
//   - ~/.gemini/antigravity/antigravity-oauth-token (Antigravity IDE / ACP)
//   - ~/.gemini/jetski-standalone-oauth-token (Desktop / standalone language_server)
type MultiFileCredentialStore struct {
	Primary   *FallbackCredentialFile
	Secondary []*FallbackCredentialFile
}

// NewMultiFileCredentialStore creates a MultiFileCredentialStore with a primary path
// (always written) and secondary paths (synced when their parent directory or file exists).
func NewMultiFileCredentialStore(primary string, secondary ...string) *MultiFileCredentialStore {
	secs := make([]*FallbackCredentialFile, 0, len(secondary))
	for _, p := range secondary {
		if strings.TrimSpace(p) != "" && p != primary {
			secs = append(secs, NewFallbackCredentialFile(p))
		}
	}
	return &MultiFileCredentialStore{
		Primary:   NewFallbackCredentialFile(primary),
		Secondary: secs,
	}
}

func (m *MultiFileCredentialStore) allStores() []*FallbackCredentialFile {
	out := make([]*FallbackCredentialFile, 0, 1+len(m.Secondary))
	if m.Primary != nil {
		out = append(out, m.Primary)
	}
	out = append(out, m.Secondary...)
	return out
}

// Read returns the active credential from the Linux token files, detecting account mismatches
// if multiple files exist with different identities.
func (m *MultiFileCredentialStore) Read() ([]byte, error) {
	var (
		chosen         []byte
		chosenIdentity string
	)
	for _, store := range m.allStores() {
		raw, err := store.Read()
		if err != nil {
			return nil, err
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		cred, err := core.InspectCredential(raw)
		if err != nil {
			if chosen == nil {
				return nil, err
			}
			continue
		}
		if cred == nil {
			continue
		}
		if chosen == nil {
			chosen = raw
			chosenIdentity = cred.Identity
			continue
		}
		if cred.Identity != chosenIdentity {
			return nil, core.NewError("检测到本机多个 Antigravity 凭据文件包含不同账号，无法确定当前登录身份。请确认账号后重试。")
		}
	}
	return chosen, nil
}

// Write writes value to the primary CLI token file and mirrors it to any existing secondary
// locations; when value == nil, deletes all token files so no stale session remains.
func (m *MultiFileCredentialStore) Write(value []byte) error {
	if value == nil {
		for _, store := range m.allStores() {
			if err := store.Write(nil); err != nil {
				return err
			}
		}
		return nil
	}
	if m.Primary != nil {
		if err := m.Primary.Write(value); err != nil {
			return err
		}
	}
	for _, store := range m.Secondary {
		// Mirror to secondary file if the file itself or its parent directory already exists.
		_, fileErr := os.Lstat(store.Path)
		_, dirErr := os.Stat(filepath.Dir(store.Path))
		if fileErr == nil || dirErr == nil {
			if err := store.Write(value); err != nil {
				return err
			}
		}
	}
	return nil
}

// DualCredentialStore coordinates both OS keyring and fallback file(s) into one canonical snapshot.
type DualCredentialStore struct {
	Keychain core.CredentialStore
	Fallback core.CredentialStore
}

// NewDualCredentialStore returns a DualCredentialStore combining keyring and fallback file store.
func NewDualCredentialStore(keychain, fallback core.CredentialStore) *DualCredentialStore {
	return &DualCredentialStore{
		Keychain: keychain,
		Fallback: fallback,
	}
}

// Read reads both stores twice to detect concurrent credential updates, then encodes a CredentialSnapshot.
func (d *DualCredentialStore) Read() ([]byte, error) {
	primary, err := d.Keychain.Read()
	if err != nil {
		return nil, err
	}
	file, err := d.Fallback.Read()
	if err != nil {
		return nil, err
	}

	primary2, err := d.Keychain.Read()
	if err != nil {
		return nil, err
	}
	file2, err := d.Fallback.Read()
	if err != nil {
		return nil, err
	}
	if !bytesEqualNilSafe(primary, primary2) || !bytesEqualNilSafe(file, file2) {
		return nil, core.ErrCredentialsUpdating
	}

	return core.CredentialSnapshot{
		Keychain: primary,
		Fallback: file,
	}.Encoded()
}

// Write writes both backing stores from the snapshot (or clears both if value == nil).
func (d *DualCredentialStore) Write(value []byte) error {
	if value == nil {
		if err := d.Keychain.Write(nil); err != nil {
			return err
		}
		return d.Fallback.Write(nil)
	}
	snap, err := core.ParseCredentialSnapshot(value)
	if err != nil {
		return err
	}
	if err := d.Keychain.Write(snap.Keychain); err != nil {
		return err
	}
	fallbackBytes := snap.Fallback
	if fallbackBytes == nil && snap.Keychain != nil {
		if activeJSON, err := snap.ActiveJSON(); err == nil && activeJSON != nil {
			fallbackBytes = activeJSON
		}
	}
	return d.Fallback.Write(fallbackBytes)
}

func isOwnedRegularFile(st unix.Stat_t) bool {
	return int(st.Uid) == os.Getuid() && (st.Mode&unix.S_IFMT) == unix.S_IFREG
}

func bytesEqualNilSafe(a, b []byte) bool {
	if (a == nil) != (b == nil) {
		return false
	}
	return bytes.Equal(a, b)
}

func readAllLimited(fd int, maxSize int, errOut error) ([]byte, error) {
	var out []byte
	buf := make([]byte, 8192)
	for {
		n, err := unix.Read(fd, buf)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return nil, errOut
		}
		if n == 0 {
			return out, nil
		}
		if len(out)+n > maxSize {
			return nil, errOut
		}
		out = append(out, buf[:n]...)
	}
}

func atomicWriteInDir(dirFD int, destName, tmpPrefix string, value []byte, errOut error) error {
	uid, err := core.NewUUID()
	if err != nil {
		return errOut
	}
	tmpName := tmpPrefix + uid + ".tmp"
	fd, err := unix.Openat(dirFD, tmpName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return errOut
	}
	moved := false
	defer func() {
		unix.Close(fd)
		if !moved {
			_ = unix.Unlinkat(dirFD, tmpName, 0)
		}
	}()

	offset := 0
	for offset < len(value) {
		n, err := unix.Write(fd, value[offset:])
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return errOut
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		offset += n
	}

	if err := unix.Fchmod(fd, 0o600); err != nil && !errors.Is(err, syscall.ENOTSUP) {
		return errOut
	}
	if err := unix.Fsync(fd); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		return errOut
	}
	if err := unix.Renameat(dirFD, tmpName, dirFD, destName); err != nil {
		return errOut
	}
	moved = true
	_ = unix.Fsync(dirFD)
	return nil
}
