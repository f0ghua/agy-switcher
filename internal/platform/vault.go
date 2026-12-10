package platform

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/fog_hua/agy-switcher/internal/core"
	"golang.org/x/sys/unix"
)

const (
	vaultFileName = "vault-v1.json"
	maxVaultSize  = 16 * 1024 * 1024
)

var errVaultIO = core.NewError("无法安全读写本地账号库。请检查数据目录权限和文件类型后重试。")

// FileVaultStore persists Vault atomically in a user-only (0700/0600) local directory.
type FileVaultStore struct {
	Dir string
}

// NewFileVaultStore creates a FileVaultStore inside dir.
func NewFileVaultStore(dir string) *FileVaultStore {
	return &FileVaultStore{Dir: dir}
}

// Load loads the vault from disk, or returns an empty v1 Vault if it does not exist yet.
func (s *FileVaultStore) Load() (core.Vault, error) {
	dirFD, err := s.openDir(false)
	if err != nil {
		return core.Vault{}, err
	}
	if dirFD < 0 {
		return core.NewVault(), nil
	}
	defer unix.Close(dirFD)

	fd, err := unix.Openat(dirFD, vaultFileName, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return core.NewVault(), nil
		}
		return core.Vault{}, errVaultIO
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || !isOwnedRegularFile(st) || st.Size < 0 || st.Size > maxVaultSize {
		return core.Vault{}, errVaultIO
	}

	raw, err := readAllLimited(fd, maxVaultSize, errVaultIO)
	if err != nil {
		return core.Vault{}, err
	}
	var vault core.Vault
	if err := json.Unmarshal(raw, &vault); err != nil {
		return core.Vault{}, core.NewError("账号库数据损坏或格式不受支持，已停止操作并保留原数据。")
	}
	if vault.Accounts == nil {
		vault.Accounts = []core.SavedAccount{}
	}
	return vault, nil
}

// Save validates and atomically writes the vault with mode 0600 and fsync.
func (s *FileVaultStore) Save(vault core.Vault) error {
	if _, err := vault.Validate(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(vault, "", "  ")
	if err != nil {
		return errVaultIO
	}
	raw = append(raw, '\n')
	if len(raw) > maxVaultSize {
		return errVaultIO
	}

	dirFD, err := s.openDir(true)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, vaultFileName, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if !isOwnedRegularFile(st) {
			return errVaultIO
		}
	} else if !errors.Is(err, syscall.ENOENT) {
		return errVaultIO
	}

	return atomicWriteInDir(dirFD, vaultFileName, ".vault-", raw, errVaultIO)
}

func (s *FileVaultStore) openDir(create bool) (int, error) {
	fd, err := unix.Open(s.Dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil && errors.Is(err, syscall.ENOENT) {
		if !create {
			return -1, nil
		}
		if mkErr := os.MkdirAll(s.Dir, 0o700); mkErr != nil {
			return -1, errVaultIO
		}
		_ = os.Chmod(s.Dir, 0o700)
		fd, err = unix.Open(s.Dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	}
	if err != nil {
		return -1, errVaultIO
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || int(st.Uid) != os.Getuid() || (st.Mode&unix.S_IFMT) != unix.S_IFDIR {
		unix.Close(fd)
		return -1, errVaultIO
	}
	return fd, nil
}

// DefaultDataDir returns the Linux data directory for agy-switcher.
func DefaultDataDir() (string, error) {
	if env := os.Getenv("AGY_SWITCHER_DATA_DIR"); env != "" {
		return env, nil
	}
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		return filepath.Join(xdg, "agy-switcher"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", core.NewError("无法确定用户主目录。")
	}
	return filepath.Join(home, ".local", "share", "agy-switcher"), nil
}

// DefaultLinuxTokenPaths returns the primary agy CLI token path and secondary
// Antigravity IDE / standalone token paths on Linux.
func DefaultLinuxTokenPaths() (primary string, secondary []string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", nil, core.NewError("无法确定用户主目录。")
	}
	primary = filepath.Join(home, ".gemini", "antigravity-cli", "antigravity-oauth-token")
	secondary = []string{
		filepath.Join(home, ".gemini", "antigravity", "antigravity-oauth-token"),
		filepath.Join(home, ".gemini", "jetski-standalone-oauth-token"),
	}
	return primary, secondary, nil
}
