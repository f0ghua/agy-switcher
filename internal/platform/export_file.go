package platform

import (
	"errors"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/fog_hua/agy-switcher/internal/core"
	"golang.org/x/sys/unix"
)

// PreflightExportWrite validates the export destination before prompting for a passphrase.
func PreflightExportWrite(path string, overwrite bool) error {
	clean, err := normalizedExportPath(path)
	if err != nil {
		return err
	}
	dirFD, err := openExportParentDir(clean)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)
	return checkExportDestination(dirFD, filepath.Base(clean), overwrite)
}

// WriteExportFile atomically writes an encrypted export bundle with mode 0600.
func WriteExportFile(data []byte, path string, overwrite bool) error {
	if len(data) > core.ExportMaxBundleSize {
		return core.NewError("导出文件过大，超过允许上限（4 MiB）。")
	}
	clean, err := normalizedExportPath(path)
	if err != nil {
		return err
	}
	dirFD, err := openExportParentDir(clean)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)

	name := filepath.Base(clean)
	if err := checkExportDestination(dirFD, name, overwrite); err != nil {
		return err
	}
	return atomicWriteInDir(dirFD, name, ".agy-export-", data, core.NewError("保存导出文件失败，请检查目标路径权限。"))
}

// ReadExportFile safely reads an encrypted export bundle up to 4 MiB.
func ReadExportFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, core.NewError("导出文件路径无效。")
	}
	clean := filepath.Clean(path)
	fd, err := unix.Open(clean, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, core.NewError("找不到导出文件：" + clean)
		}
		if errors.Is(err, syscall.EISDIR) {
			return nil, core.NewError("指定路径是一个目录，请提供导出文件路径。")
		}
		return nil, core.NewError("无法打开导出文件，请检查路径和权限。")
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, core.NewError("无法读取导出文件信息。")
	}
	fileType := st.Mode & unix.S_IFMT
	if fileType == unix.S_IFDIR {
		return nil, core.NewError("指定路径是一个目录，请提供导出文件路径。")
	}
	if fileType != unix.S_IFREG {
		return nil, core.NewError("导出路径必须是普通文件。")
	}
	if st.Size < 0 || st.Size > core.ExportMaxBundleSize {
		return nil, core.NewError("导出文件过大，超过允许上限（4 MiB）。")
	}

	return readAllLimited(fd, core.ExportMaxBundleSize, core.NewError("读取导出文件失败。"))
}

func normalizedExportPath(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", core.NewError("目标文件路径无效，请指定有效的文件名。")
	}
	clean := filepath.Clean(path)
	base := filepath.Base(clean)
	if base == "" || base == "." || base == ".." || strings.ContainsRune(base, 0) {
		return "", core.NewError("目标文件路径无效，请指定有效的文件名。")
	}
	return clean, nil
}

func openExportParentDir(cleanPath string) (int, error) {
	parent := filepath.Dir(cleanPath)
	fd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) {
			return -1, core.NewError("目标目录不存在：" + parent)
		}
		return -1, core.NewError("无法访问目标目录：" + parent)
	}
	return fd, nil
}

func checkExportDestination(dirFD int, name string, overwrite bool) error {
	var st unix.Stat_t
	err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return core.NewError("无法检查目标文件路径状态，请检查权限。")
	}
	fileType := st.Mode & unix.S_IFMT
	if fileType == unix.S_IFDIR {
		return core.NewError("目标路径是一个目录，请指定文件路径。")
	}
	if fileType == unix.S_IFLNK {
		return core.NewError("目标路径是符号链接，出于安全考虑已拒绝写入。")
	}
	if fileType != unix.S_IFREG {
		return core.NewError("目标路径不是普通文件，无法写入。")
	}
	if !overwrite {
		return core.NewError("目标文件已存在。如需覆盖，请添加 --force 选项。")
	}
	return nil
}
