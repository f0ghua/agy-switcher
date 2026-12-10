package platform

import (
	"errors"
	"os"
	"sync"

	"github.com/fog_hua/agy-switcher/internal/core"
	"golang.org/x/sys/unix"
)

var errLockFailed = core.NewError("另一个 agy-switcher 正在操作，或无法取得本地锁。请等待其他命令结束后重试。")

// FileLock provides cross-process non-blocking exclusive locking via flock(2).
type FileLock struct {
	dir string
	mu  sync.Mutex
	fd  int
}

// NewFileLock creates a FileLock using operation.lock inside dir.
func NewFileLock(dir string) *FileLock {
	return &FileLock{dir: dir, fd: -1}
}

// Acquire acquires the exclusive non-blocking flock.
func (l *FileLock) Acquire() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.fd >= 0 {
		return errLockFailed
	}

	if info, err := os.Lstat(l.dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errLockFailed
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(l.dir, 0o700); mkErr != nil {
			return errLockFailed
		}
		_ = os.Chmod(l.dir, 0o700)
	} else {
		return errLockFailed
	}

	dirFD, err := unix.Open(l.dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return errLockFailed
	}
	defer unix.Close(dirFD)

	var dirSt unix.Stat_t
	if err := unix.Fstat(dirFD, &dirSt); err != nil || int(dirSt.Uid) != os.Getuid() || (dirSt.Mode&unix.S_IFMT) != unix.S_IFDIR {
		return errLockFailed
	}

	fd, err := unix.Openat(dirFD, "operation.lock", unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return errLockFailed
	}

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil ||
		int(st.Uid) != os.Getuid() ||
		(st.Mode&unix.S_IFMT) != unix.S_IFREG ||
		st.Nlink != 1 ||
		unix.Fchmod(fd, 0o600) != nil ||
		unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		unix.Close(fd)
		return errLockFailed
	}

	l.fd = fd
	return nil
}

// Release releases the lock if held.
func (l *FileLock) Release() {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.fd >= 0 {
		_ = unix.Flock(l.fd, unix.LOCK_UN)
		_ = unix.Close(l.fd)
		l.fd = -1
	}
}
