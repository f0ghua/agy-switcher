package main

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/fog_hua/agy-switcher/internal/core"
	"github.com/fog_hua/agy-switcher/internal/platform"
)

// CLIExecutor executes parsed CLI commands against a SwitcherEngine.
type CLIExecutor struct {
	Engine              *core.SwitcherEngine
	OnProgress          func(string)
	AddTimeout          time.Duration
	AddPollInterval     time.Duration
	ReadPassphrase      func(platform.PassphrasePrompt) (string, error)
	PreflightExportFile func(path string, overwrite bool) error
	ReadExportFile      func(path string) ([]byte, error)
	WriteExportFile     func(data []byte, path string, overwrite bool) error
}

// NewCLIExecutor creates a CLIExecutor wired to live platform helpers.
func NewCLIExecutor(engine *core.SwitcherEngine, onProgress func(string)) *CLIExecutor {
	return &CLIExecutor{
		Engine:              engine,
		OnProgress:          onProgress,
		AddTimeout:          300 * time.Second,
		AddPollInterval:     500 * time.Millisecond,
		ReadPassphrase:      platform.ReadPassphrase,
		PreflightExportFile: platform.PreflightExportWrite,
		ReadExportFile:      platform.ReadExportFile,
		WriteExportFile:     platform.WriteExportFile,
	}
}

// Run executes cmd and returns the user-facing stdout output.
func (x *CLIExecutor) Run(ctx context.Context, cmd CLICommand) (string, error) {
	switch cmd.Kind {
	case CmdHelp:
		return helpText, nil
	case CmdList:
		st, err := x.Engine.Status()
		if err != nil {
			return "", err
		}
		return formatAccountList(st), nil
	case CmdAdd:
		return x.perform(func() (string, error) {
			res, err := x.Engine.AddAccount(ctx, cmd.Name, x.AddTimeout, x.AddPollInterval, func(prep core.AddPreparationResult) {
				if x.OnProgress != nil {
					x.OnProgress(formatAddWaitingNotice(prep))
				}
			})
			if err != nil {
				return "", err
			}
			return formatAddCompletedReceipt(res), nil
		})
	case CmdSave:
		return x.perform(func() (string, error) {
			if err := x.Engine.SaveCurrent(cmd.Name); err != nil {
				return "", err
			}
			return "已保存当前账号。", nil
		})
	case CmdSwitch:
		return x.perform(func() (string, error) {
			st, err := x.Engine.Status()
			if err != nil {
				return "", err
			}
			acc, err := ResolveAccount(cmd.Target, st.Accounts)
			if err != nil {
				return "", err
			}
			if err := x.Engine.SwitchAccount(ctx, acc.ID); err != nil {
				return "", err
			}
			return "账号切换完成。", nil
		})
	case CmdRename:
		return x.perform(func() (string, error) {
			st, err := x.Engine.Status()
			if err != nil {
				return "", err
			}
			acc, err := ResolveAccount(cmd.Target, st.Accounts)
			if err != nil {
				return "", err
			}
			res, err := x.Engine.RenameAccount(acc.ID, cmd.NewName)
			if err != nil {
				return "", err
			}
			return formatRenameCompletedReceipt(res), nil
		})
	case CmdRemove:
		return x.perform(func() (string, error) {
			st, err := x.Engine.Status()
			if err != nil {
				return "", err
			}
			acc, err := ResolveAccount(cmd.Target, st.Accounts)
			if err != nil {
				return "", err
			}
			res, err := x.Engine.RemoveAccount(acc.ID)
			if err != nil {
				return "", err
			}
			return formatRemoveCompletedReceipt(res), nil
		})
	case CmdExport:
		return x.perform(func() (string, error) {
			st, err := x.Engine.Status()
			if err != nil {
				return "", err
			}
			if st.PendingRecovery {
				return "", core.NewError(recoveryHint)
			}
			var targetIDs []string
			if len(cmd.Targets) == 0 {
				if len(st.Accounts) == 0 {
					return "", core.NewError("账号库中尚未保存任何账号，无法导出。")
				}
				targetIDs = nil
			} else {
				targetIDs = make([]string, len(cmd.Targets))
				for i, t := range cmd.Targets {
					acc, err := ResolveAccount(t, st.Accounts)
					if err != nil {
						return "", err
					}
					targetIDs[i] = acc.ID
				}
			}
			absPath, err := filepath.Abs(cmd.Path)
			if err != nil {
				absPath = cmd.Path
			}
			if err := x.PreflightExportFile(absPath, cmd.Force); err != nil {
				return "", err
			}
			pass, err := x.ReadPassphrase(platform.PassphrasePromptExportNew)
			if err != nil {
				return "", err
			}
			res, err := x.Engine.ExportAccounts(targetIDs, pass)
			if err != nil {
				return "", err
			}
			if err := x.WriteExportFile(res.BundleData, absPath, cmd.Force); err != nil {
				return "", err
			}
			return formatExportCompletedReceipt(res, absPath), nil
		})
	case CmdImport:
		return x.perform(func() (string, error) {
			bundleData, err := x.ReadExportFile(cmd.Path)
			if err != nil {
				return "", err
			}
			st, err := x.Engine.Status()
			if err != nil {
				return "", err
			}
			if st.PendingRecovery {
				return "", core.NewError(recoveryHint)
			}
			pass, err := x.ReadPassphrase(platform.PassphrasePromptImportExisting)
			if err != nil {
				return "", err
			}
			res, err := x.Engine.ImportAccounts(bundleData, pass, cmd.ConflictPolicy)
			if err != nil {
				return "", err
			}
			return formatImportCompletedReceipt(res), nil
		})
	case CmdBack:
		return x.perform(func() (string, error) {
			if err := x.Engine.Undo(ctx); err != nil {
				return "", err
			}
			return "已回退到上一次切换前的状态。", nil
		})
	case CmdRecover:
		return x.perform(func() (string, error) {
			if err := x.Engine.Recover(ctx); err != nil {
				return "", err
			}
			return "恢复检查完成。", nil
		})
	default:
		return "", core.NewError("未知命令。")
	}
}

func (x *CLIExecutor) perform(action func() (string, error)) (string, error) {
	receipt, err := action()
	if err != nil {
		reason := err.Error()
		if st, stErr := x.Engine.Status(); stErr == nil && st.PendingRecovery {
			return "", core.NewError(reason + "\n" + recoveryHint)
		}
		return "", core.NewError(reason)
	}

	st, err := x.Engine.Status()
	if err != nil {
		return "", core.NewError(fmt.Sprintf("%s但无法读取最新状态：%s\n请运行 agy-switcher list 检查状态。", receipt, err.Error()))
	}
	if st.PendingRecovery {
		return "", core.NewError(receipt + "\n" + recoveryHint)
	}
	return fmt.Sprintf("%s当前账号：%s", receipt, formatCurrentAccount(st)), nil
}
