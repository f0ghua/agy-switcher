package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// ErrCredentialsUpdating is returned by dual-store CredentialStore when the two stores
// changed concurrently during a read.
var ErrCredentialsUpdating = NewError("Antigravity 登录凭据正在更新，请稍后重试。")

// SwitcherEngine coordinates all account vault, credential switching, onboarding,
// export/import, and transactional rollback operations.
type SwitcherEngine struct {
	credentials CredentialStore
	storage     VaultStore
	app         AppLifecycle
	lock        OperationLock

	mu   sync.Mutex
	busy bool
}

// NewSwitcherEngine creates a new SwitcherEngine.
func NewSwitcherEngine(credentials CredentialStore, storage VaultStore, app AppLifecycle, lock OperationLock) *SwitcherEngine {
	return &SwitcherEngine{
		credentials: credentials,
		storage:     storage,
		app:         app,
		lock:        lock,
	}
}

func (e *SwitcherEngine) begin() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.busy {
		return NewError("已有操作进行中，请稍候。")
	}
	if err := e.lock.Acquire(); err != nil {
		return err
	}
	e.busy = true
	return nil
}

func (e *SwitcherEngine) end() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.busy = false
	e.lock.Release()
}

// Status returns the saved accounts, currently active account, undo availability, and recovery state.
func (e *SwitcherEngine) Status() (SwitcherStatus, error) {
	if err := e.begin(); err != nil {
		return SwitcherStatus{}, err
	}
	defer e.end()

	vault, err := e.loadValidatedVault()
	if err != nil {
		return SwitcherStatus{}, err
	}

	var current *Credential
	raw, readErr := e.credentials.Read()
	if readErr != nil {
		if vault.Pending == nil {
			return SwitcherStatus{}, readErr
		}
	} else {
		c, inspectErr := InspectCredential(raw)
		if inspectErr != nil {
			if vault.Pending == nil {
				return SwitcherStatus{}, inspectErr
			}
		} else {
			current = c
		}
	}

	id := matchingAccountID(current, vault)
	var label string
	for _, a := range vault.Accounts {
		if a.ID == id {
			label = a.Name
			break
		}
	}
	if label == "" && current != nil {
		if current.Email != "" {
			label = current.Email
		} else {
			label = "已登录账号"
		}
	}

	summaries := make([]AccountSummary, len(vault.Accounts))
	for i, a := range vault.Accounts {
		summaries[i] = AccountSummary{
			ID:      a.ID,
			Name:    a.Name,
			SavedAt: a.SavedAt,
		}
	}
	ver, err := e.app.Version()
	if err != nil {
		return SwitcherStatus{}, err
	}

	return SwitcherStatus{
		Accounts:         summaries,
		CurrentAccountID: id,
		CurrentLabel:     label,
		CanUndo:          vault.Undo != nil,
		PendingRecovery:  vault.Pending != nil,
		AppVersion:       ver,
	}, nil
}

// SaveCurrent saves or refreshes the currently signed-in account.
func (e *SwitcherEngine) SaveCurrent(name string) error {
	if err := e.begin(); err != nil {
		return err
	}
	defer e.end()

	if _, err := e.app.Version(); err != nil {
		return err
	}
	vault, err := e.readyVault()
	if err != nil {
		return err
	}
	raw, err := e.credentials.Read()
	if err != nil {
		return err
	}
	if raw == nil {
		return NewError("当前尚未登录。请先在 Antigravity / agy 中登录一次。")
	}
	current, err := ParseCredential(raw)
	if err != nil {
		return err
	}

	trimmed := strings.TrimSpace(name)
	id := matchingAccountID(&current, vault)
	existingName := ""
	existingIdx := -1
	for i, a := range vault.Accounts {
		if a.ID == id {
			existingName = a.Name
			existingIdx = i
			break
		}
	}

	label := trimmed
	if label == "" {
		if existingName != "" {
			label = existingName
		} else if current.Email != "" {
			label = current.Email
		} else {
			label = fmt.Sprintf("账号 %d", len(vault.Accounts)+1)
		}
	}

	if utf8.RuneCountInString(label) > MaxAccountNameLen ||
		containsNewline(label) || containsControlChar(label) || containsControlChar(name) {
		return NewError("账号名称请控制在 80 个字符以内，且不要包含换行、制表符等控制字符。")
	}

	for _, a := range vault.Accounts {
		if a.ID != id && a.Name == label {
			return NewError("这个名称已用于另一个账号，请换一个名称。")
		}
	}

	now := time.Now().UTC()
	if existingIdx >= 0 {
		vault.Accounts[existingIdx].Credential = append([]byte(nil), raw...)
		vault.Accounts[existingIdx].Name = label
		vault.Accounts[existingIdx].SavedAt = now
	} else {
		if len(vault.Accounts) >= MaxSavedAccounts {
			return NewError("已达到账号保存上限。")
		}
		newID, err := NewUUID()
		if err != nil {
			return err
		}
		vault.Accounts = append(vault.Accounts, SavedAccount{
			ID:         newID,
			Name:       label,
			SavedAt:    now,
			Credential: append([]byte(nil), raw...),
		})
	}
	return e.storage.Save(vault)
}

// SwitchAccount stops blocking processes, writes the target account's credentials transactionally,
// verifies readback, and relaunches if appropriate.
func (e *SwitcherEngine) SwitchAccount(ctx context.Context, id string) error {
	if err := e.begin(); err != nil {
		return err
	}
	defer e.end()

	if _, err := e.app.Version(); err != nil {
		return err
	}
	vault, err := e.readyVault()
	if err != nil {
		return err
	}
	var target *SavedAccount
	for i := range vault.Accounts {
		if vault.Accounts[i].ID == id {
			target = &vault.Accounts[i]
			break
		}
	}
	if target == nil {
		return NewError("找不到所选账号，请运行 agy-switcher list 查看账号。")
	}
	targetIdentity, err := ParseCredential(target.Credential)
	if err != nil {
		return err
	}

	current, err := e.credentials.Read()
	if err != nil {
		return err
	}
	if current != nil {
		curCred, err := InspectCredential(current)
		if err != nil {
			return err
		}
		if curCred != nil && curCred.Identity == targetIdentity.Identity {
			// Never overwrite a newer live token with an older snapshot of the same account.
			refreshed := vault.Clone()
			refreshCredential(current, &refreshed)
			return e.storage.Save(refreshed)
		}
	}

	return e.restore(ctx, RestorePoint{
		Credential: append([]byte(nil), target.Credential...),
		AccountID:  id,
	}, vault)
}

// Undo restores the previous account state before the last switch.
func (e *SwitcherEngine) Undo(ctx context.Context) error {
	if err := e.begin(); err != nil {
		return err
	}
	defer e.end()

	vault, err := e.readyVault()
	if err != nil {
		return err
	}
	if vault.Undo == nil {
		return NewError("还没有可回退的切换。")
	}
	return e.restore(ctx, *vault.Undo, vault)
}

// RenameAccount renames a saved account.
func (e *SwitcherEngine) RenameAccount(id, newName string) (RenameAccountResult, error) {
	if err := e.begin(); err != nil {
		return RenameAccountResult{}, err
	}
	defer e.end()

	vault, err := e.readyVault()
	if err != nil {
		return RenameAccountResult{}, err
	}
	trimmed, err := validateRequiredName(newName)
	if err != nil {
		return RenameAccountResult{}, err
	}

	idx := -1
	for i, a := range vault.Accounts {
		if a.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return RenameAccountResult{}, NewError("找不到所选账号，请运行 agy-switcher list 查看账号。")
	}
	for _, a := range vault.Accounts {
		if a.ID != id && a.Name == trimmed {
			return RenameAccountResult{}, NewError("这个名称已用于另一个账号，请换一个名称。")
		}
	}
	oldName := vault.Accounts[idx].Name
	if oldName == trimmed {
		return RenameAccountResult{AccountID: id, OldName: oldName, NewName: trimmed}, nil
	}
	vault.Accounts[idx].Name = trimmed
	if err := e.storage.Save(vault); err != nil {
		return RenameAccountResult{}, err
	}
	return RenameAccountResult{AccountID: id, OldName: oldName, NewName: trimmed}, nil
}

// RemoveAccount removes a saved account from the vault without signing out.
func (e *SwitcherEngine) RemoveAccount(id string) (RemoveAccountResult, error) {
	if err := e.begin(); err != nil {
		return RemoveAccountResult{}, err
	}
	defer e.end()

	vault, err := e.readyVault()
	if err != nil {
		return RemoveAccountResult{}, err
	}
	idx := -1
	for i, a := range vault.Accounts {
		if a.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return RemoveAccountResult{}, NewError("找不到所选账号，请运行 agy-switcher list 查看账号。")
	}

	removed := vault.Accounts[idx]
	vault.Accounts = append(vault.Accounts[:idx], vault.Accounts[idx+1:]...)

	removedCred, err := ParseCredential(removed.Credential)
	if err != nil {
		return RemoveAccountResult{}, err
	}

	clearedUndo := false
	if vault.Undo != nil {
		undoCred, err := InspectCredential(vault.Undo.Credential)
		if err != nil {
			return RemoveAccountResult{}, err
		}
		undoIdentity := ""
		if undoCred != nil {
			undoIdentity = undoCred.Identity
		}
		if vault.Undo.AccountID == id || undoIdentity == removedCred.Identity {
			vault.Undo = nil
			clearedUndo = true
		}
	}

	if err := e.storage.Save(vault); err != nil {
		return RemoveAccountResult{}, err
	}
	return RemoveAccountResult{
		AccountID:   removed.ID,
		RemovedName: removed.Name,
		ClearedUndo: clearedUndo,
	}, nil
}

// ExportAccounts encrypts all (if ids == nil) or selected accounts into a portable bundle.
func (e *SwitcherEngine) ExportAccounts(ids []string, passphrase string) (ExportAccountsResult, error) {
	if err := ValidateExportPassphrase(passphrase); err != nil {
		return ExportAccountsResult{}, err
	}

	var selected []SavedAccount
	if err := func() error {
		if err := e.begin(); err != nil {
			return err
		}
		defer e.end()

		vault, err := e.readyVault()
		if err != nil {
			return err
		}
		if ids != nil {
			if len(ids) == 0 {
				return NewError("请指定要导出的账号。")
			}
			seen := make(map[string]struct{}, len(ids))
			for _, id := range ids {
				if _, dup := seen[id]; dup {
					continue
				}
				seen[id] = struct{}{}
				var found *SavedAccount
				for i := range vault.Accounts {
					if vault.Accounts[i].ID == id {
						found = &vault.Accounts[i]
						break
					}
				}
				if found == nil {
					return NewError("找不到所选账号，请运行 agy-switcher list 查看账号。")
				}
				selected = append(selected, *found)
			}
			return nil
		}
		if len(vault.Accounts) == 0 {
			return NewError("账号库中尚未保存任何账号，无法导出。")
		}
		selected = append(selected, vault.Accounts...)
		return nil
	}(); err != nil {
		return ExportAccountsResult{}, err
	}

	exported := make([]ExportedAccount, len(selected))
	names := make([]string, len(selected))
	for i, acc := range selected {
		exported[i] = ExportedAccount{
			Name:       acc.Name,
			SavedAt:    SwiftDate{Time: acc.SavedAt},
			Credential: append([]byte(nil), acc.Credential...),
		}
		names[i] = acc.Name
	}

	payload := ExportPayload{
		Version:    1,
		ExportedAt: SwiftDate{Time: time.Now().UTC()},
		Accounts:   exported,
	}
	bundleData, err := SealExportBundle(payload, passphrase)
	if err != nil {
		return ExportAccountsResult{}, err
	}
	return ExportAccountsResult{
		AccountNames: names,
		BundleData:   bundleData,
	}, nil
}

// ImportAccounts decrypts an export bundle and merges its accounts into the local vault.
func (e *SwitcherEngine) ImportAccounts(bundleData []byte, passphrase string, policy ImportConflictPolicy) (ImportAccountsResult, error) {
	payload, err := OpenExportBundle(bundleData, passphrase)
	if err != nil {
		return ImportAccountsResult{}, err
	}

	if err := e.begin(); err != nil {
		return ImportAccountsResult{}, err
	}
	defer e.end()

	vault, err := e.readyVault()
	if err != nil {
		return ImportAccountsResult{}, err
	}

	changes := make([]ImportedAccountChange, 0, len(payload.Accounts))
	mutated := false

	for _, item := range payload.Accounts {
		importedCred, err := ParseCredential(item.Credential)
		if err != nil {
			return ImportAccountsResult{}, err
		}
		existingID := matchingAccountID(&importedCred, vault)
		if existingID != "" {
			idx := -1
			for i, a := range vault.Accounts {
				if a.ID == existingID {
					idx = i
					break
				}
			}
			localName := vault.Accounts[idx].Name
			switch policy {
			case ImportConflictSkip:
				changes = append(changes, ImportedAccountChange{
					OriginalName: item.Name,
					SavedName:    localName,
					Action:       ImportActionSkipped,
				})
			case ImportConflictReplace:
				vault.Accounts[idx].Credential = append([]byte(nil), item.Credential...)
				vault.Accounts[idx].SavedAt = item.SavedAt.Time
				mutated = true
				changes = append(changes, ImportedAccountChange{
					OriginalName: item.Name,
					SavedName:    localName,
					Action:       ImportActionReplaced,
				})
			}
		} else {
			if len(vault.Accounts) >= MaxSavedAccounts {
				return ImportAccountsResult{}, NewError("导入后将超过账号保存上限（50 个），已取消导入并保留本机数据。")
			}
			finalName := importedAccountName(item.Name, importedCred, vault)
			newID, err := NewUUID()
			if err != nil {
				return ImportAccountsResult{}, err
			}
			vault.Accounts = append(vault.Accounts, SavedAccount{
				ID:         newID,
				Name:       finalName,
				SavedAt:    item.SavedAt.Time,
				Credential: append([]byte(nil), item.Credential...),
			})
			mutated = true
			changes = append(changes, ImportedAccountChange{
				OriginalName: item.Name,
				SavedName:    finalName,
				Action:       ImportActionAdded,
			})
		}
	}

	if mutated {
		if err := e.storage.Save(vault); err != nil {
			return ImportAccountsResult{}, err
		}
	}
	return ImportAccountsResult{Changes: changes}, nil
}

// PrepareAddAccount saves/refreshes the current account and clears ONLY local credentials
// (no server-side sign-out/revocation).
func (e *SwitcherEngine) PrepareAddAccount(ctx context.Context) (AddPreparationResult, error) {
	res, _, err := e.prepareAddAccountInternal(ctx, "")
	return res, err
}

// AddAccount prepares a non-revoking local sign-in, waits for the new login credential to appear
// and stabilize, and automatically saves it to the vault.
func (e *SwitcherEngine) AddAccount(
	ctx context.Context,
	name string,
	timeout time.Duration,
	pollInterval time.Duration,
	onWaiting func(AddPreparationResult),
) (AddAccountResult, error) {
	trimmed, err := validateRequestedName(name)
	if err != nil {
		return AddAccountResult{}, err
	}
	prep, expectedUndo, err := e.prepareAddAccountInternal(ctx, trimmed)
	if err != nil {
		return AddAccountResult{}, err
	}
	if onWaiting != nil {
		onWaiting(prep)
	}
	if err := e.waitForStableLogin(ctx, trimmed, timeout, pollInterval); err != nil {
		return AddAccountResult{}, err
	}
	return e.saveAddedAccount(trimmed, prep, expectedUndo)
}

func (e *SwitcherEngine) prepareAddAccountInternal(ctx context.Context, requestedName string) (AddPreparationResult, *RestorePoint, error) {
	if err := e.begin(); err != nil {
		return AddPreparationResult{}, nil, err
	}
	defer e.end()

	if _, err := e.app.Version(); err != nil {
		return AddPreparationResult{}, nil, err
	}
	vault, err := e.readyVault()
	if err != nil {
		return AddPreparationResult{}, nil, err
	}
	if requestedName != "" {
		for _, a := range vault.Accounts {
			if a.Name == requestedName {
				return AddPreparationResult{}, nil, NewError("这个名称已用于已有账号，请换一个名称。")
			}
		}
	}

	curRaw, err := e.credentials.Read()
	if err != nil {
		return AddPreparationResult{}, nil, err
	}
	if curRaw == nil {
		running, err := e.app.IsRunning(ctx)
		if err != nil {
			return AddPreparationResult{}, nil, err
		}
		if !running {
			if err := e.app.Start(ctx); err != nil {
				return AddPreparationResult{}, nil, err
			}
		}
		if _, err := e.verifiedLiveCredential(nil); err != nil {
			return AddPreparationResult{}, nil, err
		}
		return AddPreparationResult{AlreadySignedOut: true}, vault.Undo, nil
	}

	wasRunning, err := e.app.IsRunning(ctx)
	if err != nil {
		return AddPreparationResult{}, nil, err
	}
	if err := e.app.Stop(ctx); err != nil {
		return AddPreparationResult{}, nil, err
	}

	var (
		journal      *Vault
		prepResult   AddPreparationResult
		expectedUndo *RestorePoint
	)
	txErr := func() error {
		if err := e.app.AssertStopped(ctx); err != nil {
			return err
		}
		original, err := e.credentials.Read()
		if err != nil {
			return err
		}
		originalIdentity, err := InspectCredential(original)
		if err != nil {
			return err
		}
		if original == nil {
			if err := e.app.Start(ctx); err != nil {
				return err
			}
			if _, err := e.verifiedLiveCredential(nil); err != nil {
				return err
			}
			prepResult = AddPreparationResult{AlreadySignedOut: true}
			expectedUndo = vault.Undo
			return nil
		}

		next := vault.Clone()
		var autoSavedName, preservedName, pointAccountID string

		if originalIdentity != nil {
			existingID := matchingAccountID(originalIdentity, next)
			if existingID != "" {
				for i := range next.Accounts {
					if next.Accounts[i].ID == existingID {
						next.Accounts[i].Credential = append([]byte(nil), original...)
						next.Accounts[i].SavedAt = time.Now().UTC()
						preservedName = next.Accounts[i].Name
						pointAccountID = existingID
						break
					}
				}
			} else {
				if len(next.Accounts) >= MaxSavedAccounts {
					return NewError("已达到账号保存上限。")
				}
				label := automaticName(*originalIdentity, next, requestedName)
				newID, err := NewUUID()
				if err != nil {
					return err
				}
				next.Accounts = append(next.Accounts, SavedAccount{
					ID:         newID,
					Name:       label,
					SavedAt:    time.Now().UTC(),
					Credential: append([]byte(nil), original...),
				})
				autoSavedName = label
				pointAccountID = newID
			}
		}

		point := RestorePoint{
			Credential: append([]byte(nil), original...),
			AccountID:  pointAccountID,
		}
		next.Pending = &PendingTransaction{
			Original:   point,
			WasRunning: wasRunning,
		}
		if err := e.storage.Save(next); err != nil {
			if loaded, loadErr := e.storage.Load(); loadErr == nil && loaded.Equal(next) {
				j := next.Clone()
				journal = &j
			}
			return err
		}
		j := next.Clone()
		journal = &j

		if err := e.app.AssertStopped(ctx); err != nil {
			return err
		}
		if err := e.writeAndVerify(nil); err != nil {
			return err
		}
		if err := e.app.Start(ctx); err != nil {
			return err
		}
		if _, err := e.verifiedLiveCredential(nil); err != nil {
			return err
		}
		if originalIdentity != nil {
			u := point
			next.Undo = &u
		}
		next.Pending = nil
		if err := e.storage.Save(next); err != nil {
			return err
		}

		prepResult = AddPreparationResult{
			AlreadySignedOut:     originalIdentity == nil,
			AutoSavedAccountName: autoSavedName,
			PreservedAccountName: preservedName,
		}
		expectedUndo = next.Undo
		return nil
	}()
	if txErr != nil {
		return AddPreparationResult{}, nil, e.handleTransactionFailure(ctx, txErr, journal, wasRunning, "准备添加账号", "操作前")
	}
	return prepResult, expectedUndo, nil
}

func (e *SwitcherEngine) waitForStableLogin(ctx context.Context, requestedName string, timeout, pollInterval time.Duration) error {
	deadline := time.Now().Add(timeout)
	saveHint := ""
	if requestedName != "" {
		saveHint = fmt.Sprintf(" %q", requestedName)
	}
	var candidateRaw []byte

	for {
		if err := ctx.Err(); err != nil {
			return NewError("已取消等待新账号登录。原账号已保留，可运行 agy-switcher back 切回原账号。")
		}
		current, err := e.readLoginCandidate(saveHint)
		if err != nil {
			return err
		}
		if current != nil {
			if bytes.Equal(candidateRaw, current) || pollInterval <= 0 || !time.Now().Before(deadline) {
				return nil
			}
			candidateRaw = current
		} else {
			candidateRaw = nil
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return NewError(fmt.Sprintf("等待新账号登录超时。如果稍后完成登录，请运行 agy-switcher save%s；如需取消，可运行 agy-switcher back 切回原账号。", saveHint))
		}
		delay := pollInterval
		if remaining < delay {
			delay = remaining
		}
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return NewError("已取消等待新账号登录。原账号已保留，可运行 agy-switcher back 切回原账号。")
			case <-timer.C:
			}
		}
	}
}

func (e *SwitcherEngine) readLoginCandidate(saveHint string) ([]byte, error) {
	raw, err := e.credentials.Read()
	if err != nil {
		if errors.Is(err, ErrCredentialsUpdating) {
			return nil, nil
		}
		return nil, NewError(fmt.Sprintf("等待登录时无法读取凭据：%s\n完成登录后可手动运行 agy-switcher save%s。", err.Error(), saveHint))
	}
	if raw == nil {
		return nil, nil
	}
	cred, err := InspectCredential(raw)
	if err != nil {
		if IsSwitcherError(err) {
			// One store may have updated slightly before the other; wait for both to settle.
			return nil, nil
		}
		return nil, err
	}
	if cred == nil {
		return nil, nil
	}
	return raw, nil
}

func (e *SwitcherEngine) saveAddedAccount(requestedName string, preparation AddPreparationResult, expectedUndo *RestorePoint) (AddAccountResult, error) {
	if err := e.begin(); err != nil {
		return AddAccountResult{}, err
	}
	defer e.end()

	if _, err := e.app.Version(); err != nil {
		return AddAccountResult{}, err
	}
	vault, err := e.readyVault()
	if err != nil {
		return AddAccountResult{}, err
	}
	if !vault.Undo.Equal(expectedUndo) {
		return AddAccountResult{}, NewError("等待期间检测到其他切换操作，已停止自动保存。请运行 agy-switcher list 检查当前状态。")
	}
	raw, err := e.credentials.Read()
	if err != nil {
		return AddAccountResult{}, err
	}
	if raw == nil {
		return AddAccountResult{}, NewError("未检测到已登录的新账号凭据。请确认已在 Antigravity / agy 完成登录后运行 agy-switcher save。")
	}
	current, err := ParseCredential(raw)
	if err != nil {
		return AddAccountResult{}, err
	}

	if existingID := matchingAccountID(&current, vault); existingID != "" {
		for i := range vault.Accounts {
			if vault.Accounts[i].ID == existingID {
				existingName := vault.Accounts[i].Name
				vault.Accounts[i].Credential = append([]byte(nil), raw...)
				vault.Accounts[i].SavedAt = time.Now().UTC()
				if err := e.storage.Save(vault); err != nil {
					return AddAccountResult{}, err
				}
				ignored := ""
				if requestedName != "" && requestedName != existingName {
					ignored = requestedName
				}
				return AddAccountResult{
					Preparation:              preparation,
					SavedAccountName:         existingName,
					RefreshedExistingAccount: true,
					IgnoredRequestedName:     ignored,
				}, nil
			}
		}
	}

	if len(vault.Accounts) >= MaxSavedAccounts {
		return AddAccountResult{}, NewError("已达到账号保存上限。")
	}
	label := ""
	if requestedName != "" {
		for _, a := range vault.Accounts {
			if a.Name == requestedName {
				return AddAccountResult{}, NewError(fmt.Sprintf("名称「%s」已被其他账号使用，请运行 agy-switcher save <新名称> 保存当前账号。", requestedName))
			}
		}
		label = requestedName
	} else {
		label = automaticName(current, vault, "")
	}
	newID, err := NewUUID()
	if err != nil {
		return AddAccountResult{}, err
	}
	vault.Accounts = append(vault.Accounts, SavedAccount{
		ID:         newID,
		Name:       label,
		SavedAt:    time.Now().UTC(),
		Credential: append([]byte(nil), raw...),
	})
	if err := e.storage.Save(vault); err != nil {
		return AddAccountResult{}, err
	}
	return AddAccountResult{
		Preparation:              preparation,
		SavedAccountName:         label,
		RefreshedExistingAccount: false,
	}, nil
}

// Recover rolls back any interrupted switch/add transaction recorded in the vault journal.
func (e *SwitcherEngine) Recover(ctx context.Context) error {
	if err := e.begin(); err != nil {
		return err
	}
	defer e.end()

	vault, err := e.loadValidatedVault()
	if err != nil {
		return err
	}
	if vault.Pending == nil {
		return nil
	}
	if _, err := e.app.Version(); err != nil {
		return err
	}
	return e.rollback(ctx, *vault.Pending, vault)
}

func (e *SwitcherEngine) restore(ctx context.Context, target RestorePoint, vault Vault) error {
	if _, err := e.app.Version(); err != nil {
		return err
	}
	if _, err := InspectCredential(target.Credential); err != nil {
		return err
	}
	wasRunning, err := e.app.IsRunning(ctx)
	if err != nil {
		return err
	}
	if err := e.app.Stop(ctx); err != nil {
		return err
	}

	var journal *Vault
	txErr := func() error {
		if err := e.app.AssertStopped(ctx); err != nil {
			return err
		}
		original, err := e.credentials.Read()
		if err != nil {
			return err
		}
		originalIdentity, err := InspectCredential(original)
		if err != nil {
			return err
		}

		next := vault.Clone()
		if original != nil {
			refreshCredential(original, &next)
		}
		point := RestorePoint{
			Credential: append([]byte(nil), original...),
			AccountID:  matchingAccountID(originalIdentity, next),
		}
		next.Pending = &PendingTransaction{
			Original:   point,
			WasRunning: wasRunning,
		}
		if err := e.storage.Save(next); err != nil {
			if loaded, loadErr := e.storage.Load(); loadErr == nil && loaded.Equal(next) {
				j := next.Clone()
				journal = &j
			}
			return err
		}
		j := next.Clone()
		journal = &j

		if err := e.app.AssertStopped(ctx); err != nil {
			return err
		}
		if err := e.writeAndVerify(target.Credential); err != nil {
			return err
		}
		if err := e.app.Start(ctx); err != nil {
			return err
		}
		live, err := e.verifiedLiveCredential(target.Credential)
		if err != nil {
			return err
		}
		if live != nil {
			refreshCredential(live, &next)
		}
		u := point
		next.Undo = &u
		next.Pending = nil
		return e.storage.Save(next)
	}()
	if txErr != nil {
		return e.handleTransactionFailure(ctx, txErr, journal, wasRunning, "切换", "切换前")
	}
	return nil
}

func (e *SwitcherEngine) handleTransactionFailure(ctx context.Context, txErr error, journal *Vault, wasRunning bool, operation, beforeLabel string) error {
	reason := txErr.Error()
	// Use an uncancellable context so rollback finishes even if the user pressed Ctrl+C mid-write.
	recoveryCtx := context.WithoutCancel(ctx)
	if journal != nil && journal.Pending != nil {
		if rbErr := e.rollback(recoveryCtx, *journal.Pending, *journal); rbErr != nil {
			return NewError(fmt.Sprintf("%s未完成，自动恢复也未完成。恢复点已保留，请运行 agy-switcher recover。\n原因：%s\n恢复：%s",
				operation, reason, rbErr.Error()))
		}
		return NewError(fmt.Sprintf("%s未完成，已恢复%s的账号。\n原因：%s", operation, beforeLabel, reason))
	}
	if wasRunning {
		if startErr := e.app.Start(recoveryCtx); startErr != nil {
			return NewError(fmt.Sprintf("账号未被修改，但 Antigravity 未能重新启动。请手动打开应用。\n原因：%s", reason))
		}
	}
	return NewError(fmt.Sprintf("账号未被修改。\n原因：%s", reason))
}

func (e *SwitcherEngine) rollback(ctx context.Context, pending PendingTransaction, vault Vault) error {
	if err := e.app.Stop(ctx); err != nil {
		return err
	}
	// A failed commit may already have cleared pending; restore the journal before mutating credentials.
	loaded, loadErr := e.storage.Load()
	if loadErr != nil || !loaded.Pending.Equal(&pending) {
		j := vault.Clone()
		p := pending
		j.Pending = &p
		if err := e.storage.Save(j); err != nil {
			return err
		}
	}
	if err := e.app.AssertStopped(ctx); err != nil {
		return err
	}
	if err := e.writeAndVerify(pending.Original.Credential); err != nil {
		return err
	}
	if pending.WasRunning {
		if err := e.app.Start(ctx); err != nil {
			return err
		}
	}
	current, err := e.verifiedLiveCredential(pending.Original.Credential)
	if err != nil {
		return err
	}
	recovered := vault.Clone()
	recovered.Pending = nil
	if current != nil {
		refreshCredential(current, &recovered)
	}
	return e.storage.Save(recovered)
}

func (e *SwitcherEngine) verifiedLiveCredential(expected []byte) ([]byte, error) {
	live, err := e.credentials.Read()
	if err != nil {
		return nil, err
	}
	actualCred, err := InspectCredential(live)
	if err != nil {
		return nil, err
	}
	expectedCred, err := InspectCredential(expected)
	if err != nil {
		return nil, err
	}
	actualID, expectedID := "", ""
	if actualCred != nil {
		actualID = actualCred.Identity
	}
	if expectedCred != nil {
		expectedID = expectedCred.Identity
	}
	if actualID != expectedID {
		return nil, NewError("启动后的登录状态与恢复目标不一致。")
	}
	return live, nil
}

func (e *SwitcherEngine) writeAndVerify(value []byte) error {
	if err := e.credentials.Write(value); err != nil {
		return err
	}
	readBack, err := e.credentials.Read()
	if err != nil {
		return err
	}
	if bytesEqualOrBothNil(readBack, value) {
		return nil
	}
	// On headless Linux where OS Secret Service is unavailable/locked, only the file store
	// persists the token; verify that the active token JSON matches byte-for-byte.
	if value == nil {
		cred, err := InspectCredential(readBack)
		if err != nil || cred != nil {
			return NewError("登录凭据写入校验失败。")
		}
		return nil
	}
	if readBack == nil {
		return NewError("登录凭据写入校验失败。")
	}
	wantSnap, err := ParseCredentialSnapshot(value)
	if err != nil {
		return NewError("登录凭据写入校验失败。")
	}
	gotSnap, err := ParseCredentialSnapshot(readBack)
	if err != nil {
		return NewError("登录凭据写入校验失败。")
	}
	wantJSON, err := wantSnap.ActiveJSON()
	if err != nil {
		return NewError("登录凭据写入校验失败。")
	}
	gotJSON, err := gotSnap.ActiveJSON()
	if err != nil || !bytesEqualOrBothNil(gotJSON, wantJSON) {
		return NewError("登录凭据写入校验失败。")
	}
	return nil
}

func (e *SwitcherEngine) loadValidatedVault() (Vault, error) {
	v, err := e.storage.Load()
	if err != nil {
		return Vault{}, err
	}
	return v.Validate()
}

func (e *SwitcherEngine) readyVault() (Vault, error) {
	v, err := e.loadValidatedVault()
	if err != nil {
		return Vault{}, err
	}
	if v.Pending != nil {
		return Vault{}, NewError("上次切换中断，请先运行 agy-switcher recover，再进行其他操作。")
	}
	return v, nil
}

func matchingAccountID(cred *Credential, vault Vault) string {
	if cred == nil {
		return ""
	}
	for _, a := range vault.Accounts {
		if c, err := ParseCredential(a.Credential); err == nil && c.Identity == cred.Identity {
			return a.ID
		}
	}
	return ""
}

func refreshCredential(raw []byte, vault *Vault) {
	cred, err := ParseCredential(raw)
	if err != nil {
		return
	}
	for i := range vault.Accounts {
		if c, err := ParseCredential(vault.Accounts[i].Credential); err == nil && c.Identity == cred.Identity {
			vault.Accounts[i].Credential = append([]byte(nil), raw...)
			vault.Accounts[i].SavedAt = time.Now().UTC()
			return
		}
	}
}

func validateRequestedName(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if utf8.RuneCountInString(trimmed) > MaxAccountNameLen ||
		containsNewline(raw) || containsNewline(trimmed) ||
		containsControlChar(trimmed) || containsControlChar(raw) {
		return "", NewError("账号名称请控制在 80 个字符以内，且不要包含换行、制表符等控制字符。")
	}
	return trimmed, nil
}

func validateRequiredName(raw string) (string, error) {
	trimmed, err := validateRequestedName(raw)
	if err != nil {
		return "", err
	}
	if trimmed == "" {
		return "", NewError("账号名称不能为空，请输入 1 至 80 个字符。")
	}
	return trimmed, nil
}

func isValidAutomaticName(candidate string, vault Vault, reservedName string) bool {
	if candidate == "" || utf8.RuneCountInString(candidate) > MaxAccountNameLen ||
		containsNewline(candidate) || containsControlChar(candidate) {
		return false
	}
	if reservedName != "" && candidate == reservedName {
		return false
	}
	for _, a := range vault.Accounts {
		if a.Name == candidate {
			return false
		}
	}
	return true
}

func importedAccountName(preferred string, cred Credential, vault Vault) string {
	if isValidAutomaticName(preferred, vault, "") {
		return preferred
	}
	for suffix := 2; suffix <= 100; suffix++ {
		tag := fmt.Sprintf(" (%d)", suffix)
		maxBase := MaxAccountNameLen - utf8.RuneCountInString(tag)
		if maxBase < 1 {
			maxBase = 1
		}
		base := strings.TrimSpace(truncateRunes(preferred, maxBase))
		if base != "" {
			candidate := base + tag
			if isValidAutomaticName(candidate, vault, "") {
				return candidate
			}
		}
	}
	return automaticName(cred, vault, "")
}

func automaticName(cred Credential, vault Vault, reservedName string) string {
	if cred.Email != "" {
		if isValidAutomaticName(cred.Email, vault, reservedName) {
			return cred.Email
		}
		for suffix := 2; suffix <= 100; suffix++ {
			candidate := fmt.Sprintf("%s (%d)", cred.Email, suffix)
			if isValidAutomaticName(candidate, vault, reservedName) {
				return candidate
			}
		}
	}
	for idx := len(vault.Accounts) + 1; ; idx++ {
		candidate := fmt.Sprintf("账号 %d", idx)
		if isValidAutomaticName(candidate, vault, reservedName) {
			return candidate
		}
	}
}

func truncateRunes(s string, maxRunes int) string {
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes])
}
