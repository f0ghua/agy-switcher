package main

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/fog_hua/agy-switcher/internal/core"
)

// CommandKind identifies the parsed CLI subcommand.
type CommandKind int

const (
	CmdHelp CommandKind = iota
	CmdList
	CmdAdd
	CmdSave
	CmdSwitch
	CmdRename
	CmdRemove
	CmdExport
	CmdImport
	CmdBack
	CmdRecover
)

// CLICommand represents a parsed and syntactically validated command.
type CLICommand struct {
	Kind           CommandKind
	Name           string
	Target         string
	NewName        string
	Path           string
	Targets        []string
	Force          bool
	ConflictPolicy core.ImportConflictPolicy
}

// ParseCommand parses CLI arguments (excluding argv[0]).
func ParseCommand(args []string) (CLICommand, error) {
	if len(args) == 0 {
		return CLICommand{Kind: CmdList}, nil
	}
	verb := args[0]
	rest := args[1:]

	if verb == "help" || verb == "--help" || verb == "-h" {
		if len(rest) != 0 {
			return CLICommand{}, core.NewError("用法：agy-switcher help")
		}
		return CLICommand{Kind: CmdHelp}, nil
	}

	known := map[string]bool{
		"add": true, "save": true, "list": true, "switch": true,
		"rename": true, "remove": true, "rm": true,
		"export": true, "import": true,
		"back": true, "undo": true, "recover": true,
	}
	if !known[verb] {
		return CLICommand{}, core.NewError("未知命令。运行 agy-switcher help 查看用法。")
	}
	if len(rest) == 1 && (rest[0] == "--help" || rest[0] == "-h") {
		return CLICommand{Kind: CmdHelp}, nil
	}

	switch verb {
	case "save":
		_, vals, err := parseOperandsWithFlags(rest, nil)
		if err != nil {
			return CLICommand{}, err
		}
		if len(vals) > 1 {
			return CLICommand{}, core.NewError("用法：agy-switcher save [名称]。名称含空格时请加引号。")
		}
		name := ""
		if len(vals) == 1 {
			name, err = validateCLIName(vals[0])
			if err != nil {
				return CLICommand{}, err
			}
		}
		return CLICommand{Kind: CmdSave, Name: name}, nil

	case "add":
		_, vals, err := parseOperandsWithFlags(rest, nil)
		if err != nil {
			return CLICommand{}, err
		}
		if len(vals) > 1 {
			return CLICommand{}, core.NewError("用法：agy-switcher add [名称]。名称含空格时请加引号。")
		}
		name := ""
		if len(vals) == 1 {
			name, err = validateCLIName(vals[0])
			if err != nil {
				return CLICommand{}, err
			}
		}
		return CLICommand{Kind: CmdAdd, Name: name}, nil

	case "switch":
		_, vals, err := parseOperandsWithFlags(rest, nil)
		if err != nil {
			return CLICommand{}, err
		}
		if len(vals) != 1 {
			return CLICommand{}, core.NewError("用法：agy-switcher switch <名称|序号|UUID>。名称含空格时请加引号。")
		}
		target, err := validateCLIName(vals[0])
		if err != nil {
			return CLICommand{}, err
		}
		return CLICommand{Kind: CmdSwitch, Target: target}, nil

	case "rename":
		_, vals, err := parseOperandsWithFlags(rest, nil)
		if err != nil {
			return CLICommand{}, err
		}
		if len(vals) != 2 {
			return CLICommand{}, core.NewError("用法：agy-switcher rename <名称|序号|UUID> <新名称>。名称含空格时请加引号。")
		}
		target, err := validateCLIName(vals[0])
		if err != nil {
			return CLICommand{}, err
		}
		newName, err := validateCLIName(vals[1])
		if err != nil {
			return CLICommand{}, err
		}
		return CLICommand{Kind: CmdRename, Target: target, NewName: newName}, nil

	case "remove", "rm":
		_, vals, err := parseOperandsWithFlags(rest, nil)
		if err != nil {
			return CLICommand{}, err
		}
		if len(vals) != 1 {
			return CLICommand{}, core.NewError("用法：agy-switcher remove <名称|序号|UUID>。名称含空格时请加引号。")
		}
		target, err := validateCLIName(vals[0])
		if err != nil {
			return CLICommand{}, err
		}
		return CLICommand{Kind: CmdRemove, Target: target}, nil

	case "export":
		flags, vals, err := parseOperandsWithFlags(rest, map[string]bool{"-f": true, "--force": true})
		if err != nil {
			return CLICommand{}, err
		}
		if len(vals) == 0 {
			return CLICommand{}, core.NewError("用法：agy-switcher export [--force] <文件路径> [名称|序号|UUID ...]。")
		}
		path, err := validateCLIPath(vals[0])
		if err != nil {
			return CLICommand{}, err
		}
		rawTargets := vals[1:]
		if len(rawTargets) > core.MaxSavedAccounts {
			return CLICommand{}, core.NewError("一次最多指定 50 个要导出的账号。")
		}
		targets := make([]string, len(rawTargets))
		for i, t := range rawTargets {
			targets[i], err = validateCLIName(t)
			if err != nil {
				return CLICommand{}, err
			}
		}
		return CLICommand{
			Kind:    CmdExport,
			Path:    path,
			Targets: targets,
			Force:   flags["-f"] || flags["--force"],
		}, nil

	case "import":
		flags, vals, err := parseOperandsWithFlags(rest, map[string]bool{"--replace": true})
		if err != nil {
			return CLICommand{}, err
		}
		if len(vals) != 1 {
			return CLICommand{}, core.NewError("用法：agy-switcher import [--replace] <文件路径>。")
		}
		path, err := validateCLIPath(vals[0])
		if err != nil {
			return CLICommand{}, err
		}
		policy := core.ImportConflictSkip
		if flags["--replace"] {
			policy = core.ImportConflictReplace
		}
		return CLICommand{
			Kind:           CmdImport,
			Path:           path,
			ConflictPolicy: policy,
		}, nil

	default:
		if len(rest) != 0 {
			return CLICommand{}, core.NewError("此命令不接受额外参数。运行 agy-switcher help 查看用法。")
		}
		switch verb {
		case "list":
			return CLICommand{Kind: CmdList}, nil
		case "back", "undo":
			return CLICommand{Kind: CmdBack}, nil
		default:
			return CLICommand{Kind: CmdRecover}, nil
		}
	}
}

func parseOperandsWithFlags(args []string, allowed map[string]bool) (map[string]bool, []string, error) {
	flags := make(map[string]bool)
	var operands []string
	literalOnly := false
	for _, arg := range args {
		if !literalOnly && arg == "--" {
			literalOnly = true
			continue
		}
		if !literalOnly && strings.HasPrefix(arg, "-") {
			if allowed != nil && allowed[arg] {
				flags[arg] = true
				continue
			}
			return nil, nil, core.NewError("不支持此选项。名称或路径以 - 开头时，请在其前添加 --；运行 agy-switcher help 查看用法。")
		}
		operands = append(operands, arg)
	}
	return flags, operands, nil
}

func validateCLIPath(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\u0085\u2028\u2029") || strings.ContainsRune(raw, 0) || hasControlRune(raw) {
		return "", core.NewError("文件路径不能包含换行、制表符等控制字符。")
	}
	if strings.TrimSpace(raw) == "" {
		return "", core.NewError("请提供有效的文件路径。")
	}
	return raw, nil
}

func validateCLIName(raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\u0085\u2028\u2029") || hasControlRune(raw) {
		return "", core.NewError("名称或目标不能包含换行、制表符等控制字符。")
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || utf8.RuneCountInString(trimmed) > core.MaxAccountNameLen {
		return "", core.NewError("名称或目标须为 1 至 80 个字符；自动命名请直接运行 agy-switcher save。")
	}
	return trimmed, nil
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// ResolveAccount resolves a target string by exact name first, then UUID, then 1-based index.
func ResolveAccount(target string, accounts []core.AccountSummary) (core.AccountSummary, error) {
	var named []core.AccountSummary
	for _, a := range accounts {
		if a.Name == target {
			named = append(named, a)
		}
	}
	if len(named) > 1 {
		return core.AccountSummary{}, core.NewError("存在多个同名账号。请运行 agy-switcher list，并使用 UUID 指定账号。")
	}
	if len(named) == 1 {
		return named[0], nil
	}

	if normUUID, ok := core.NormalizeUUID(target); ok {
		var matches []core.AccountSummary
		for _, a := range accounts {
			if strings.EqualFold(a.ID, normUUID) {
				matches = append(matches, a)
			}
		}
		if len(matches) != 1 {
			return core.AccountSummary{}, core.NewError("该 UUID 未能唯一匹配账号。请运行 agy-switcher list 查看账号。")
		}
		return matches[0], nil
	}

	if isAllDigits(target) {
		num, err := strconv.Atoi(target)
		if err != nil || num <= 0 || num > len(accounts) {
			return core.AccountSummary{}, core.NewError("账号序号超出范围。请运行 agy-switcher list 查看从 1 开始的序号。")
		}
		return accounts[num-1], nil
	}

	return core.AccountSummary{}, core.NewError("找不到该账号。请使用完整名称、列表序号或 UUID；不支持模糊匹配。")
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
