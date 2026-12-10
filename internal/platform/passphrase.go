package platform

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"unicode/utf8"

	"github.com/fog_hua/agy-switcher/internal/core"
	"golang.org/x/sys/unix"
)

// PassphrasePrompt distinguishes export (new passphrase with confirmation) from import.
type PassphrasePrompt int

const (
	PassphrasePromptExportNew PassphrasePrompt = iota
	PassphrasePromptImportExisting
)

var errNoPassphraseInput = core.NewError("无法读取口令：请在交互式终端中运行，或通过标准输入提供口令。")

// ReadPassphrase reads a passphrase without echo on interactive TTYs, or from piped stdin.
func ReadPassphrase(prompt PassphrasePrompt) (string, error) {
	fd := int(os.Stdin.Fd())
	if _, err := unix.IoctlGetTermios(fd, unix.TCGETS); err == nil {
		switch prompt {
		case PassphrasePromptExportNew:
			first, err := readSilentTTYLine(fd, fmt.Sprintf("请输入导出加密口令（至少 %d 位）：", core.ExportMinPassphrase))
			if err != nil {
				return "", err
			}
			if err := core.ValidateExportPassphrase(first); err != nil {
				return "", err
			}
			confirm, err := readSilentTTYLine(fd, "请再次输入导出加密口令：")
			if err != nil {
				return "", err
			}
			if first != confirm {
				return "", core.NewError("两次输入的口令不一致，已取消导出。")
			}
			return first, nil
		case PassphrasePromptImportExisting:
			pass, err := readSilentTTYLine(fd, "请输入导出文件解密口令：")
			if err != nil {
				return "", err
			}
			if err := core.ValidateImportPassphrase(pass); err != nil {
				return "", err
			}
			return pass, nil
		}
	}

	line, err := readLineBytes(fd)
	if err != nil {
		return "", err
	}
	switch prompt {
	case PassphrasePromptExportNew:
		if err := core.ValidateExportPassphrase(line); err != nil {
			return "", err
		}
	case PassphrasePromptImportExisting:
		if err := core.ValidateImportPassphrase(line); err != nil {
			return "", err
		}
	}
	return line, nil
}

func readSilentTTYLine(fd int, prompt string) (string, error) {
	orig, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return "", core.NewError("无法读取终端配置以隐藏输入回显。")
	}
	silent := *orig
	silent.Lflag &^= unix.ECHO

	_, _ = os.Stderr.WriteString(prompt)
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &silent); err != nil {
		return "", core.NewError("无法隐藏终端输入回显，已取消操作。")
	}
	defer func() {
		_ = unix.IoctlSetTermios(fd, unix.TCSETS, orig)
		_, _ = os.Stderr.WriteString("\n")
	}()

	return readLineBytes(fd)
}

func readLineBytes(fd int) (string, error) {
	maxBytes := core.ExportMaxPassphrase*4 + 4
	buf := make([]byte, 0, 64)
	defer func() {
		for i := range buf {
			buf[i] = 0
		}
	}()

	var one [1]byte
	sawAny := false
	for {
		n, err := unix.Read(fd, one[:])
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return "", core.NewError("读取口令失败。")
		}
		if n == 0 {
			if !sawAny {
				return "", errNoPassphraseInput
			}
			break
		}
		sawAny = true
		if one[0] == '\n' {
			break
		}
		if one[0] == '\r' {
			continue
		}
		if len(buf) >= maxBytes {
			return "", core.NewError("口令长度超出上限。")
		}
		buf = append(buf, one[0])
	}
	if !utf8.Valid(buf) {
		return "", core.NewError("口令包含无效的 UTF-8 字符。")
	}
	return string(buf), nil
}
