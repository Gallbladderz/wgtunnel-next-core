package fakeip

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type ledgerState struct {
	Prefixes   [2]string
	High       [2]uint64
	Generation uint64
}

type ledger struct {
	path      string
	lock      *os.File
	guard     *os.File
	state     ledgerState
	journal   string
	namespace [16]byte
	catalogID [32]byte // SHA-256 of the fixed catalog header, including its namespace.
	stable    bool
	recovered bool
	fs        stateFS
}

func poolIdentity(pools [2]pool) (id [2]string) {
	for i, p := range pools {
		if p.prefix.IsValid() {
			id[i] = p.prefix.String()
		}
	}
	return id
}

// Provision creates the allocation ledger once in a private, durable directory.
// Keep one fixed path for the namespace. Never recreate lost state or restore
// an older copy of it while clients could still hold synthetic addresses.
func Provision(path string, cfg PoolConfig) error {
	return provision(path, cfg, false)
}

// ProvisionAnchored creates a namespace whose independent anchor detects replacement
// of one state file. Losing either file leaves the namespace closed.
func ProvisionAnchored(path string, cfg PoolConfig) error {
	return provision(path, cfg, true)
}

func provision(path string, cfg PoolConfig, anchor bool) error {
	pools, err := validatePools(cfg)
	if err != nil {
		return err
	}
	if path == "" {
		return ErrConfig
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrState, err)
	}
	defer lock.Close()
	if err := lockFile(lock); err != nil {
		return fmt.Errorf("%w: %w", ErrState, err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return ErrState
	}
	if anchor {
		if _, err := os.Lstat(path + ".anchor"); !errors.Is(err, os.ErrNotExist) {
			return ErrState
		}
	}
	state := ledgerState{Prefixes: poolIdentity(pools)}
	if anchor {
		if err := writeState(path+".anchor", state); err != nil {
			return err
		}
	}
	return writeState(path, state)
}

func openLedger(path string, pools [2]pool, anchor bool, fs stateFS) (*ledger, error) {
	if path == "" {
		return nil, ErrConfig
	}
	if anchor {
		return openAnchored(path, path+".journal", pools, fs)
	}
	lock, err := openStateLock(path + ".lock")
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			lock.Close()
		}
	}()
	state, err := readState(path)
	if err != nil {
		return nil, err
	}
	if err := validateState(state, pools); err != nil {
		return nil, err
	}
	l := &ledger{path: path, lock: lock, state: state, fs: fs}
	ready = true
	return l, nil
}

func (l *ledger) persist(state ledgerState) error {
	if l.catalogID != ([32]byte{}) {
		j := stableJournal{
			ledgerJournal: ledgerJournal{Phase: journalUpdate, Namespace: l.namespace, From: l.state, To: state},
			Catalog:       l.catalogID,
		}
		if err := l.fs.writeRecord(l.journal, stableJournalMagic, j); err != nil {
			return err
		}
		return l.commitStable(j, false, false)
	}
	if l.journal != "" {
		return l.transact(journalUpdate, state)
	}
	if err := l.fs.writeRecord(l.path, "", state); err != nil {
		return err
	}
	l.state = state
	return nil
}

func (l *ledger) blockSize() uint64 {
	if l.catalogID != ([32]byte{}) {
		return stableBlockSize
	}
	return legacyBlockSize
}

func (l *ledger) advanceGeneration() error {
	state := l.state
	if state.Generation == ^uint64(0) {
		return stateError(ErrStateConsistency, "generation exhausted", nil)
	}
	state.Generation++
	return l.persist(state)
}

func validateState(state ledgerState, pools [2]pool) error {
	if state.Prefixes != poolIdentity(pools) {
		return stateError(ErrStateNamespace, "pool prefixes", nil)
	}
	for i, p := range pools {
		if (p.last == 0 && state.High[i] != 0) || (p.last > 0 && state.High[i] >= p.last) {
			return stateError(ErrStateConsistency, "high-water mark outside pool", nil)
		}
	}
	return nil
}

func (l *ledger) close() error {
	err := l.lock.Close()
	if l.guard != nil {
		err = errors.Join(err, l.guard.Close())
	}
	l.lock, l.guard = nil, nil
	return err
}

var (
	ErrStateMissing     = errors.New("missing state")
	ErrStateCorrupt     = errors.New("corrupt state")
	ErrStateNamespace   = errors.New("namespace mismatch")
	ErrStateConsistency = errors.New("rollback or inconsistent state")
	ErrStateLocked      = errors.New("state already locked")
	ErrStateStorage     = errors.New("storage failure")
)

func stateError(kind error, operation string, cause error) error {
	// Report the record and errno without leaking the private filesystem path.
	for {
		switch err := cause.(type) {
		case *os.PathError:
			cause = err.Err
		case *os.LinkError:
			cause = err.Err
		default:
			if cause == nil {
				return fmt.Errorf("%w: %w (%s)", ErrState, kind, operation)
			}
			return fmt.Errorf("%w: %w (%s): %w", ErrState, kind, operation, cause)
		}
	}
}

func fileError(path string, err error) error {
	kind := ErrStateStorage
	if errors.Is(err, os.ErrNotExist) {
		kind = ErrStateMissing
	}
	return stateError(kind, filepath.Base(path), err)
}

func openStateLock(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fileError(path, err)
	}
	if !info.Mode().IsRegular() || info.Size() != 0 {
		return nil, stateError(ErrStateCorrupt, filepath.Base(path), nil)
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, fileError(path, err)
	}
	if err := lockFile(file); err != nil {
		file.Close()
		return nil, stateError(lockError(err), filepath.Base(path), err)
	}
	return file, nil
}

func readState(path string) (ledgerState, error) {
	var state ledgerState
	raw, err := readRecord(path)
	if err == nil {
		err = decodeRecord(path, raw, "", &state)
	}
	return state, err
}

func readRecord(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fileError(path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, stateError(ErrStateCorrupt, filepath.Base(path), nil)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fileError(path, err)
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 1024))
	if err != nil {
		return nil, fileError(path, err)
	}
	return raw, nil
}

func decodeRecord(path string, raw []byte, magic string, value any) error {
	if len(raw) <= len(magic)+sha256.Size || len(raw) == 1024 || string(raw[:len(magic)]) != magic {
		return stateError(ErrStateCorrupt, filepath.Base(path), nil)
	}
	raw = raw[len(magic):]
	checksum, body := raw[:sha256.Size], raw[sha256.Size:]
	if [sha256.Size]byte(checksum) != sha256.Sum256(body) || json.Unmarshal(body, value) != nil {
		return stateError(ErrStateCorrupt, filepath.Base(path), nil)
	}
	canonical, err := json.Marshal(value)
	if err != nil || string(canonical) != string(body) {
		return stateError(ErrStateCorrupt, filepath.Base(path), nil)
	}
	return nil
}

func writeState(path string, state ledgerState) error {
	return (stateFS{}).writeRecord(path, "", state)
}

func (fs stateFS) writeRecord(path, magic string, value any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	checksum := sha256.Sum256(body)
	data := append([]byte(magic), checksum[:]...)
	if err := fs.replace(path, append(data, body...)); err != nil {
		return stateError(ErrStateStorage, filepath.Base(path), err)
	}
	return nil
}

type stateFS struct {
	fault func(path, step string) error
}

func (fs stateFS) checkpoint(path, step string) error {
	if fs.fault == nil {
		return nil
	}
	return fs.fault(path, step)
}

func (fs stateFS) replace(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	defer file.Close()
	if err := fs.checkpoint(path, "create"); err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := fs.checkpoint(path, "write"); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := fs.checkpoint(path, "file-sync"); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if err := fs.checkpoint(path, "rename"); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	return fs.checkpoint(path, "dir-sync")
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
