package platform

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/fog_hua/agy-switcher/internal/core"
)

const (
	maxListedProcesses = 5
	defaultPollDelay   = 250 * time.Millisecond
	waitUpdateThrottle = 2 * time.Second
)

var shellNames = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "fish": true,
	"dash": true, "ksh": true, "csh": true, "tcsh": true,
	"nu": true, "pwsh": true, "tmux": true, "screen": true,
}

// ProcessInfo describes a detected blocking agy / Antigravity process on Linux.
type ProcessInfo struct {
	PID    int
	Path   string
	Kind   ProcessKind
	Origin string
}

// ProcessKind classifies detected processes.
type ProcessKind int

const (
	ProcessKindCLI ProcessKind = iota
	ProcessKindDesktop
	ProcessKindLanguageServer
)

// LinuxLifecycle implements core.AppLifecycle for Linux (agy CLI + optional Antigravity Desktop).
type LinuxLifecycle struct {
	DesktopPath string
	OnProgress  func(string)
	// ScanFunc allows overriding /proc scanning in tests.
	ScanFunc func() []ProcessInfo
	// WaitForBlockers controls whether Stop waits until blocking processes exit (true) or aborts immediately.
	WaitForBlockers bool
}

// NewLinuxLifecycle creates a LinuxLifecycle using AGY_DESKTOP_PATH if set.
func NewLinuxLifecycle(onProgress func(string)) *LinuxLifecycle {
	return &LinuxLifecycle{
		DesktopPath:     strings.TrimSpace(os.Getenv("AGY_DESKTOP_PATH")),
		OnProgress:      onProgress,
		WaitForBlockers: true,
	}
}

// Version returns the installed agy CLI or Desktop version identifier.
func (l *LinuxLifecycle) Version() (string, error) {
	if agyPath, err := exec.LookPath("agy"); err == nil && agyPath != "" {
		return "agy-cli (linux)", nil
	}
	if l.DesktopPath != "" {
		if _, err := os.Stat(l.DesktopPath); err == nil {
			return "antigravity-desktop (linux)", nil
		}
	}
	return "linux", nil
}

// IsRunning reports whether Antigravity Desktop is currently running.
func (l *LinuxLifecycle) IsRunning(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	for _, p := range l.scan() {
		if p.Kind == ProcessKindDesktop {
			return true, nil
		}
	}
	return false, nil
}

// Stop stops Antigravity Desktop (via SIGTERM) and waits for any blocking agy / language_server
// processes to exit before credentials are mutated.
func (l *LinuxLifecycle) Stop(ctx context.Context) error {
	var (
		lastPIDs      []int
		lastReportAt  time.Time
		signaledPIDs  = make(map[int]bool)
		reportedWait  bool
	)

	for {
		if err := ctx.Err(); err != nil {
			return core.NewError("已取消操作，账号未被修改。")
		}
		procs := l.scan()
		if len(procs) == 0 {
			if reportedWait && l.OnProgress != nil {
				l.OnProgress("agy / Antigravity 相关进程已退出，正在继续操作...")
			}
			return nil
		}

		// Gracefully signal Antigravity Desktop processes once.
		for _, p := range procs {
			if p.Kind == ProcessKindDesktop && !signaledPIDs[p.PID] {
				_ = syscall.Kill(p.PID, syscall.SIGTERM)
				signaledPIDs[p.PID] = true
			}
		}

		if !l.WaitForBlockers {
			return core.NewError(FormatBlockingMessage(procs, false))
		}

		pids := extractPIDs(procs)
		now := time.Now()
		if !intsEqual(pids, lastPIDs) && (lastReportAt.IsZero() || now.Sub(lastReportAt) >= waitUpdateThrottle) {
			lastPIDs = pids
			lastReportAt = now
			reportedWait = true
			if l.OnProgress != nil {
				l.OnProgress(FormatBlockingMessage(procs, true))
			}
		}

		timer := time.NewTimer(defaultPollDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return core.NewError("已取消操作，账号未被修改。")
		case <-timer.C:
		}
	}
}

// AssertStopped verifies that no agy, Antigravity Desktop, or language_server processes are running.
func (l *LinuxLifecycle) AssertStopped(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return core.NewError("已取消操作，账号未被修改。")
	}
	procs := l.scan()
	if len(procs) > 0 {
		return core.NewError(FormatBlockingMessage(procs, false))
	}
	return nil
}

// Start relaunches Antigravity Desktop if AGY_DESKTOP_PATH is configured and a GUI display is active.
// For pure Linux CLI (`agy`) usage, Start is a no-op.
func (l *LinuxLifecycle) Start(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.DesktopPath == "" {
		return nil
	}
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return nil
	}
	cmd := exec.Command(l.DesktopPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return core.NewError("无法启动 Antigravity：" + err.Error())
	}
	_ = cmd.Process.Release()
	return nil
}

func (l *LinuxLifecycle) scan() []ProcessInfo {
	if l.ScanFunc != nil {
		return deduplicateSortProcesses(l.ScanFunc())
	}
	return deduplicateSortProcesses(scanLinuxProcesses(l.DesktopPath))
}

func scanLinuxProcesses(desktopPath string) []ProcessInfo {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	myPID := os.Getpid()
	myUID := uint32(os.Getuid())
	cleanDesktop := ""
	if desktopPath != "" {
		if resolved, err := filepath.EvalSymlinks(desktopPath); err == nil {
			cleanDesktop = resolved
		} else {
			cleanDesktop = filepath.Clean(desktopPath)
		}
	}

	var found []ProcessInfo
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || pid == myPID {
			continue
		}
		procDir := filepath.Join("/proc", entry.Name())
		info, err := os.Stat(procDir)
		if err != nil {
			continue
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != myUID {
			continue
		}

		exePath, _ := os.Readlink(filepath.Join(procDir, "exe"))
		exePath = strings.TrimSuffix(exePath, " (deleted)")
		cmdline := readProcCmdline(filepath.Join(procDir, "cmdline"))
		kind, matched := classifyLinuxProcess(exePath, cmdline, cleanDesktop)
		if !matched {
			continue
		}
		displayPath := exePath
		if displayPath == "" && len(cmdline) > 0 {
			displayPath = cmdline[0]
		}
		found = append(found, ProcessInfo{
			PID:    pid,
			Path:   displayPath,
			Kind:   kind,
			Origin: resolveLinuxOrigin(pid),
		})
	}
	return found
}

func classifyLinuxProcess(exePath string, cmdline []string, desktopPath string) (ProcessKind, bool) {
	exeBase := filepath.Base(exePath)
	arg0Base := ""
	if len(cmdline) > 0 {
		arg0Base = filepath.Base(cmdline[0])
	}

	// Never match agy-switcher itself.
	if exeBase == "agy-switcher" || arg0Base == "agy-switcher" {
		return 0, false
	}

	if desktopPath != "" && exePath == desktopPath {
		return ProcessKindDesktop, true
	}

	lowerExe := strings.ToLower(exeBase)
	lowerArg0 := strings.ToLower(arg0Base)

	if lowerExe == "agy" || lowerArg0 == "agy" {
		return ProcessKindCLI, true
	}
	if lowerExe == "antigravity" || lowerArg0 == "antigravity" {
		return ProcessKindDesktop, true
	}
	if strings.HasPrefix(lowerExe, "language_server") || strings.HasPrefix(lowerArg0, "language_server") {
		joined := strings.ToLower(exePath + " " + strings.Join(cmdline, " "))
		if strings.Contains(joined, "antigravity") || strings.Contains(joined, "gemini") || strings.Contains(joined, "jetski") {
			return ProcessKindLanguageServer, true
		}
	}
	return 0, false
}

func readProcCmdline(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return nil
	}
	parts := bytes.Split(bytes.TrimRight(raw, "\x00"), []byte{0})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) > 0 {
			out = append(out, string(p))
		}
	}
	return out
}

func resolveLinuxOrigin(pid int) string {
	ppid := readPPID(pid)
	if ppid <= 0 {
		return ""
	}
	if ppid == 1 {
		return "独立后台进程"
	}

	var directParent, shell string
	cur := ppid
	for depth := 0; depth < 8 && cur > 1; depth++ {
		exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", cur))
		exe = strings.TrimSuffix(exe, " (deleted)")
		name := filepath.Base(exe)
		if name == "" || name == "." || name == "/" {
			name = readComm(cur)
		}
		if name == "systemd" || name == "init" {
			if directParent == "" && shell == "" {
				return "独立后台进程"
			}
			break
		}
		if directParent == "" && name != "" {
			directParent = name
		}
		if shell == "" && shellNames[strings.ToLower(name)] {
			shell = name
		}
		next := readPPID(cur)
		if next <= 0 || next == cur {
			break
		}
		cur = next
	}

	if shell != "" {
		return fmt.Sprintf("由 %s 启动", sanitizeInline(shell))
	}
	if directParent != "" {
		return fmt.Sprintf("父进程：%s", sanitizeInline(directParent))
	}
	return ""
}

func readPPID(pid int) int {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	idx := bytes.LastIndexByte(raw, ')')
	if idx < 0 || idx+2 >= len(raw) {
		return 0
	}
	fields := strings.Fields(string(raw[idx+2:]))
	if len(fields) < 2 {
		return 0
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0
	}
	return ppid
}

func readComm(pid int) string {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// FormatBlockingMessage formats a user-friendly conflict warning with PIDs and kill hints.
func FormatBlockingMessage(processes []ProcessInfo, waiting bool) string {
	sorted := deduplicateSortProcesses(processes)
	var lines []string
	if waiting {
		lines = append(lines, "检测到 agy / Antigravity 进程仍在运行，为避免操作期间并发刷新登录凭据，正在等待其退出：")
	} else {
		lines = append(lines, "检测到 agy / Antigravity 进程仍在运行，为避免操作期间并发刷新登录凭据，已中止本次操作：")
	}

	limit := len(sorted)
	if limit > maxListedProcesses {
		limit = maxListedProcesses
	}
	for _, p := range sorted[:limit] {
		suffix := ""
		if p.Origin != "" {
			suffix = "（" + sanitizeInline(p.Origin) + "）"
		}
		lines = append(lines, fmt.Sprintf("  - PID %d: %s%s", p.PID, sanitizeInline(p.Path), suffix))
	}
	if len(sorted) > maxListedProcesses {
		lines = append(lines, fmt.Sprintf("  - ... 等共 %d 个进程", len(sorted)))
	}

	lines = append(lines, "处理建议：")
	lines = append(lines, "  1. 请先在对应终端中退出 agy（/exit 或 Ctrl+D），或退出 Antigravity 应用。")
	if len(sorted) <= maxListedProcesses {
		pidStrs := make([]string, len(sorted))
		for i, p := range sorted {
			pidStrs[i] = strconv.Itoa(p.PID)
		}
		lines = append(lines, fmt.Sprintf("  2. 若确认不再需要，可手动结束进程：kill %s", strings.Join(pidStrs, " ")))
	}
	if waiting {
		lines = append(lines, "等待上述进程退出后将自动继续（按 Ctrl+C 取消）...")
	}
	return strings.Join(lines, "\n")
}

func deduplicateSortProcesses(in []ProcessInfo) []ProcessInfo {
	cp := append([]ProcessInfo(nil), in...)
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].PID != cp[j].PID {
			return cp[i].PID < cp[j].PID
		}
		return cp[i].Path < cp[j].Path
	})
	out := make([]ProcessInfo, 0, len(cp))
	seen := make(map[int]bool, len(cp))
	for _, p := range cp {
		if !seen[p.PID] {
			seen[p.PID] = true
			out = append(out, p)
		}
	}
	return out
}

func extractPIDs(procs []ProcessInfo) []int {
	pids := make([]int, len(procs))
	for i, p := range procs {
		pids[i] = p.PID
	}
	return pids
}

func intsEqual(a, b []int) bool {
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

func sanitizeInline(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.IsControl(r) || r == '\n' || r == '\r' {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// NewLiveEngine wires the real Linux Secret Service + Linux OAuth token files, vault store, flock, and lifecycle.
func NewLiveEngine(onProgress func(string)) (*core.SwitcherEngine, error) {
	dataDir, err := DefaultDataDir()
	if err != nil {
		return nil, err
	}
	primaryToken, secondaryTokens, err := DefaultLinuxTokenPaths()
	if err != nil {
		return nil, err
	}

	creds := NewDualCredentialStore(
		NewSecretServiceStore(),
		NewMultiFileCredentialStore(primaryToken, secondaryTokens...),
	)
	vault := NewFileVaultStore(dataDir)
	lock := NewFileLock(dataDir)
	lifecycle := NewLinuxLifecycle(onProgress)

	return core.NewSwitcherEngine(creds, vault, lifecycle, lock), nil
}
