package main

import (
	"fmt"
	"os"
	"strings"
	"unicode"

	"github.com/fog_hua/agy-switcher/internal/core"
)

const helpText = `agy-switcher — 切换本机 Antigravity / agy 账号（Linux 版）

用法：agy-switcher <命令>

  save [名称]                       保存当前已登录账号；省略名称时自动命名
  add [名称]                        保存当前账号，静默清空本机凭据，等待登录新账号后自动保存
  list                              列出账号及当前状态（默认命令）
  switch <名称|序号|UUID>           切换到已保存的账号
  rename <名称|序号|UUID> <新名称>  重命名已保存的账号
  remove <名称|序号|UUID>           从账号库移除已保存的账号（不影响当前登录；别名：rm）
  export [--force] <文件> [账号...] 用口令加密导出全部或指定账号到文件（与 macOS/Windows 版兼容）
  import [--replace] <文件>         从加密导出文件导入账号到本机账号库（默认跳过已有账号）
  back                              回退到上一次切换前的状态（别名：undo）
  recover                           恢复中断的操作
  help                              显示帮助（也支持 --help、-h）

添加第二个账号：直接运行 agy-switcher add [名称]（不触发服务端登出，避免原账号凭据失效），
然后在另一终端运行 agy 完成登录（或在 Antigravity 中登录），登录完成后将自动保存。

  agy-switcher save "个人"
  agy-switcher add "工作"
  agy-switcher switch "个人"
  agy-switcher rename "个人" "主号"
  agy-switcher remove "工作"
  agy-switcher export ~/agy-accounts.agy
  agy-switcher import ~/agy-accounts.agy

切换、重命名、移除和导出均优先匹配完整名称，再匹配 UUID，最后匹配从 1 开始的列表序号。
名称含空格请加引号；以 - 开头请使用 --，例如：save -- "-工作"。
Linux 会同步管理 Secret Service 钥匙串（gemini/antigravity，锁定或无桌面时自动回退）与本机凭据文件
（~/.gemini/antigravity-cli/antigravity-oauth-token、~/.gemini/antigravity/antigravity-oauth-token、~/.gemini/jetski-standalone-oauth-token），
账号库默认保存在 ${XDG_DATA_HOME:-~/.local/share}/agy-switcher/vault-v1.json（权限 0600）。`

const recoveryHint = "存在中断的操作，请先运行 agy-switcher recover。"

func formatAccountList(status core.SwitcherStatus) string {
	lines := []string{
		fmt.Sprintf("当前账号：%s", formatCurrentAccount(status)),
		"",
	}
	if len(status.Accounts) == 0 {
		lines = append(lines, "尚未保存账号。")
	} else {
		for i, acc := range status.Accounts {
			marker := ""
			if acc.ID == status.CurrentAccountID {
				marker = "  [当前]"
			}
			lines = append(lines, fmt.Sprintf("%d. %s%s", i+1, plainText(acc.Name), marker))
			lines = append(lines, fmt.Sprintf("   保存时间：%s", acc.SavedAt.Local().Format("2006-01-02 15:04:05 -07:00")))
			lines = append(lines, fmt.Sprintf("   UUID：%s", acc.ID))
		}
	}
	lines = append(lines, "")
	if status.CanUndo {
		if status.PendingRecovery {
			lines = append(lines, "回退记录：有（请先恢复中断操作）")
		} else {
			lines = append(lines, "回退记录：有（agy-switcher back）")
		}
	} else {
		lines = append(lines, "回退记录：无")
	}
	if status.PendingRecovery {
		lines = append(lines, "中断操作：有（agy-switcher recover）")
	} else {
		lines = append(lines, "中断操作：无")
	}
	if len(status.Accounts) < 2 {
		lines = append(lines, "")
		lines = append(lines, "首次使用：运行 agy-switcher add [名称] 即可保留当前账号并在登录新账号后自动保存；以后使用 agy-switcher switch 切换。")
	}
	return strings.Join(lines, "\n")
}

func formatAddWaitingNotice(res core.AddPreparationResult) string {
	var prefix string
	switch {
	case res.AlreadySignedOut:
		prefix = "当前已是未登录状态。"
	case res.AutoSavedAccountName != "":
		prefix = fmt.Sprintf("已自动保存原账号「%s」，静默清空本机凭据（未触发服务端登出）。", plainText(res.AutoSavedAccountName))
	case res.PreservedAccountName != "":
		prefix = fmt.Sprintf("已保留并更新原账号「%s」，静默清空本机凭据（未触发服务端登出）。", plainText(res.PreservedAccountName))
	default:
		prefix = "已静默清空本机凭据（未触发服务端登出）。"
	}
	return prefix + "\n请在另一终端运行 agy（或打开 Antigravity）登录新账号，登录完成后将自动保存（按 Ctrl+C 取消，可运行 agy-switcher back 切回原账号）..."
}

func formatAddCompletedReceipt(res core.AddAccountResult) string {
	name := plainText(res.SavedAccountName)
	if res.RefreshedExistingAccount {
		if res.IgnoredRequestedName != "" {
			return fmt.Sprintf("检测到登录的是已有账号「%s」，已刷新其凭据（未更名为「%s」）。", name, plainText(res.IgnoredRequestedName))
		}
		return fmt.Sprintf("检测到登录的是已有账号「%s」，已刷新其凭据。", name)
	}
	return fmt.Sprintf("已添加并保存新账号「%s」。", name)
}

func formatRenameCompletedReceipt(res core.RenameAccountResult) string {
	oldName := plainText(res.OldName)
	newName := plainText(res.NewName)
	if oldName == newName {
		return fmt.Sprintf("账号「%s」名称未变化。", newName)
	}
	return fmt.Sprintf("已将账号「%s」重命名为「%s」。", oldName, newName)
}

func formatRemoveCompletedReceipt(res core.RemoveAccountResult) string {
	name := plainText(res.RemovedName)
	if res.ClearedUndo {
		return fmt.Sprintf("已移除账号「%s」，并清除指向该账号的回退记录。", name)
	}
	return fmt.Sprintf("已移除账号「%s」。", name)
}

func formatExportCompletedReceipt(res core.ExportAccountsResult, path string) string {
	safeNames := make([]string, len(res.AccountNames))
	for i, n := range res.AccountNames {
		safeNames[i] = plainText(n)
	}
	return fmt.Sprintf("已加密导出 %d 个账号（%s）到：%s\n提示：导出文件包含登录凭据，请妥善保管；在其他设备运行 agy-switcher import <文件> 即可导入使用。\n",
		len(res.AccountNames), strings.Join(safeNames, "、"), plainText(path))
}

func formatImportCompletedReceipt(res core.ImportAccountsResult) string {
	var parts []string
	if n := res.AddedCount(); n > 0 {
		parts = append(parts, fmt.Sprintf("新增 %d 个", n))
	}
	if n := res.ReplacedCount(); n > 0 {
		parts = append(parts, fmt.Sprintf("更新 %d 个", n))
	}
	if n := res.SkippedCount(); n > 0 {
		parts = append(parts, fmt.Sprintf("跳过 %d 个已有账号", n))
	}
	var header string
	if res.AddedCount() == 0 && res.ReplacedCount() == 0 {
		header = fmt.Sprintf("未导入新账号（%s）：", strings.Join(parts, "，"))
	} else {
		header = fmt.Sprintf("导入完成（%s）：", strings.Join(parts, "，"))
	}
	lines := []string{header}
	for _, ch := range res.Changes {
		orig := plainText(ch.OriginalName)
		saved := plainText(ch.SavedName)
		switch ch.Action {
		case core.ImportActionAdded:
			if orig == saved {
				lines = append(lines, fmt.Sprintf("  + %s", saved))
			} else {
				lines = append(lines, fmt.Sprintf("  + %s → %s（原名称已存在）", orig, saved))
			}
		case core.ImportActionReplaced:
			lines = append(lines, fmt.Sprintf("  ~ %s（已更新凭据）", saved))
		case core.ImportActionSkipped:
			lines = append(lines, fmt.Sprintf("  - %s（已存在，已跳过）", saved))
		}
	}
	if res.AddedCount() > 0 || res.ReplacedCount() > 0 {
		lines = append(lines, "提示：运行 agy-switcher switch <名称> 即可切换到导入的账号。")
	} else if res.SkippedCount() > 0 {
		lines = append(lines, "如需用导出文件覆盖已有账号凭据，请添加 --replace 选项。")
	}
	return strings.Join(lines, "\n") + "\n"
}

func formatCurrentAccount(status core.SwitcherStatus) string {
	for _, a := range status.Accounts {
		if a.ID == status.CurrentAccountID {
			return plainText(a.Name)
		}
	}
	if status.CurrentLabel != "" {
		return fmt.Sprintf("%s（未保存）", plainText(status.CurrentLabel))
	}
	if status.PendingRecovery {
		return "等待恢复"
	}
	return "未登录"
}

func writeProgress(msg string) {
	_, _ = fmt.Fprintln(os.Stderr, sanitizeMultiline(msg))
}

func writeError(msg string) {
	_, _ = fmt.Fprintf(os.Stderr, "错误：%s\n", sanitizeMultiline(msg))
}

func sanitizeMultiline(msg string) string {
	lines := strings.Split(msg, "\n")
	for i, line := range lines {
		lines[i] = plainText(line)
	}
	return strings.Join(lines, "\n")
}

func plainText(s string) string {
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
