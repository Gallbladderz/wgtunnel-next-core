package fakeip

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
)

const (
	stateMagic      = "FIP2S\n"
	journalMagic    = "FIP2J\n"
	legacyBlockSize = 64
)

type journalPhase string

const (
	journalInitial journalPhase = "initialize"
	journalMigrate journalPhase = "migrate"
	journalUpdate  journalPhase = "update"
	journalClean   journalPhase = "clean"
)

type anchoredState struct {
	Namespace [16]byte
	State     ledgerState
}

// The journal identifies one exact transition. After both copies are durable
// it becomes a receipt for the committed state, before any address can escape.
type ledgerJournal struct {
	Phase     journalPhase
	Namespace [16]byte
	From, To  ledgerState
}

func openNamespaceLedger(root string, pools [2]pool, initialize bool, fs stateFS) (_ *ledger, err error) {
	return openNamespaceLedgerVersion(root, pools, initialize, fs, true)
}

func openNamespaceLedgerVersion(root string, pools [2]pool, initialize bool, fs stateFS, stable bool) (_ *ledger, err error) {
	if root == "" {
		return nil, ErrConfig
	}
	guard, err := os.Open(root)
	if err != nil {
		return nil, fileError(root, err)
	}
	defer func() {
		if err != nil {
			guard.Close()
		}
	}()
	info, err := guard.Stat()
	if err != nil {
		return nil, fileError(root, err)
	}
	if !info.IsDir() {
		return nil, stateError(ErrStateCorrupt, "namespace root", nil)
	}
	// Serialize first use before the stable lock file exists. Keep this lock
	// for the session so a second new runtime cannot own this namespace.
	if err := lockFile(guard); err != nil {
		return nil, stateError(lockError(err), "namespace root", err)
	}
	namespace := filepath.Join(root, "geo-routing-v1")
	l := &ledger{
		path: filepath.Join(namespace, "allocations"), journal: namespace + ".initialized",
		guard: guard, fs: fs, stable: stable,
	}
	raw, err := readRecord(l.journal)
	if !initialize || !errors.Is(err, ErrStateMissing) {
		if err != nil {
			return nil, err
		}
		if _, err := l.openNamespace(raw, pools); err != nil {
			return nil, err
		}
		return l.finishOpen()
	}
	if _, err := os.Lstat(namespace); err == nil {
		return nil, stateError(ErrStateMissing, "initialization marker", nil)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fileError(namespace, err)
	}
	j := ledgerJournal{Phase: journalInitial, To: ledgerState{Prefixes: poolIdentity(pools)}}
	if _, err := rand.Read(j.Namespace[:]); err != nil {
		return nil, stateError(ErrStateStorage, "namespace identity", err)
	}
	if err := fs.writeRecord(l.journal, journalMagic, j); err != nil {
		return nil, err
	}
	if _, err := l.openInitial(j, pools, false); err != nil {
		return nil, err
	}
	return l.finishOpen()
}

func (l *ledger) openNamespace(raw []byte, pools [2]pool) (*ledger, error) {
	if len(raw) != 0 && !(l.stable && hasMagic(raw, stableJournalMagic)) {
		var j ledgerJournal
		if err := decodeRecord(l.journal, raw, journalMagic, &j); err != nil {
			return nil, err
		}
		if err := j.validate(pools); err != nil {
			return nil, err
		}
		if j.Phase == journalInitial {
			return l.openInitial(j, pools, true)
		}
	}
	if err := requireDirectory(filepath.Dir(l.path)); err != nil {
		return nil, err
	}
	return l.openCopies(pools, raw, true)
}

func (l *ledger) finishOpen() (*ledger, error) {
	if l.stable && l.catalogID == ([32]byte{}) {
		if err := l.upgradeCatalog(); err != nil {
			l.lock.Close()
			return nil, err
		}
	}
	return l, nil
}

func requireDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fileError(path, err)
	}
	if !info.IsDir() {
		return stateError(ErrStateCorrupt, "namespace directory", nil)
	}
	return nil
}

func (l *ledger) openInitial(j ledgerJournal, pools [2]pool, recovering bool) (_ *ledger, err error) {
	dir := filepath.Dir(l.path)
	if err := syncDirectory(filepath.Dir(dir)); err != nil {
		return nil, stateError(ErrStateStorage, "initialization marker", err)
	}
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, stateError(ErrStateStorage, "namespace directory", err)
	}
	if err := requireDirectory(dir); err != nil {
		return nil, err
	}
	if err := l.fs.checkpoint(dir, "mkdir"); err != nil {
		return nil, stateError(ErrStateStorage, "namespace directory", err)
	}
	if err := syncDirectory(filepath.Dir(dir)); err != nil {
		return nil, stateError(ErrStateStorage, "namespace directory", err)
	}
	if err := l.fs.checkpoint(dir, "dir-sync"); err != nil {
		return nil, stateError(ErrStateStorage, "namespace directory", err)
	}
	lockPath := l.path + ".lock"
	lock, err := openStateLock(lockPath)
	if errors.Is(err, ErrStateMissing) {
		// Copy publication starts only after the stable lock is durable.
		for _, path := range []string{l.path, l.path + ".anchor"} {
			if _, err := os.Lstat(path); err == nil {
				return nil, stateError(ErrStateMissing, "initialization lock", nil)
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, fileError(path, err)
			}
		}
		lock, err = createStateLock(lockPath, l.fs)
	}
	if err != nil {
		return nil, err
	}
	l.lock = lock
	defer func() {
		if err != nil {
			lock.Close()
		}
	}()
	if err := syncInitialLock(lock, l.fs); err != nil {
		return nil, stateError(ErrStateStorage, "initialization lock", err)
	}
	if err := l.replay(j, recovering); err != nil {
		return nil, err
	}
	l.recovered = recovering
	return l, nil
}

func createStateLock(path string, fs stateFS) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, stateError(ErrStateStorage, "initialization lock", err)
	}
	if err := fs.checkpoint(path, "create"); err != nil {
		file.Close()
		return nil, stateError(ErrStateStorage, "initialization lock", err)
	}
	if err := lockFile(file); err != nil {
		file.Close()
		return nil, stateError(lockError(err), "initialization lock", err)
	}
	return file, nil
}

func syncInitialLock(file *os.File, fs stateFS) error {
	if err := file.Sync(); err != nil {
		return err
	}
	if err := fs.checkpoint(file.Name(), "file-sync"); err != nil {
		return err
	}
	if err := syncDirectory(filepath.Dir(file.Name())); err != nil {
		return err
	}
	return fs.checkpoint(file.Name(), "dir-sync")
}

func openAnchored(path, journal string, pools [2]pool, fs stateFS) (*ledger, error) {
	l := &ledger{path: path, journal: journal, fs: fs}
	return l.openCopies(pools, nil, false)
}

func (l *ledger) openCopies(pools [2]pool, raw []byte, managed bool) (_ *ledger, err error) {
	l.lock, err = openStateLock(l.path + ".lock")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			l.lock.Close()
		}
	}()
	if !managed {
		raw, err = readRecord(l.journal)
		if err != nil && !errors.Is(err, ErrStateMissing) {
			return nil, err
		}
	}
	if len(raw) == 0 {
		if err := l.migrate(pools); err != nil {
			return nil, err
		}
	} else if l.stable && hasMagic(raw, stableJournalMagic) {
		if err := l.replayStable(raw, pools); err != nil {
			return nil, err
		}
	} else {
		var j ledgerJournal
		if err := decodeRecord(l.journal, raw, journalMagic, &j); err != nil {
			return nil, err
		}
		if err := j.validate(pools); err != nil {
			return nil, err
		}
		if j.Phase == journalInitial {
			return nil, stateError(ErrStateConsistency, "unexpected initialization record", nil)
		}
		if err := l.replay(j, j.Phase != journalClean); err != nil {
			return nil, err
		}
		l.recovered = j.Phase != journalClean
	}
	return l, nil
}

func (l *ledger) migrate(pools [2]pool) error {
	state, err := readCopy(l.path, false)
	if err != nil {
		return err
	}
	anchor, err := readCopy(l.path+".anchor", false)
	if err != nil {
		return err
	}
	if state != anchor || state.Namespace != ([16]byte{}) {
		return stateError(ErrStateConsistency, "legacy copies or marker", nil)
	}
	if err := validateState(state.State, pools); err != nil {
		return err
	}
	l.state = state.State
	if _, err := rand.Read(l.namespace[:]); err != nil {
		return stateError(ErrStateStorage, "namespace identity", err)
	}
	return l.transact(journalMigrate, l.state)
}

func (l *ledger) transact(phase journalPhase, to ledgerState) error {
	j := ledgerJournal{Phase: phase, Namespace: l.namespace, From: l.state, To: to}
	if err := l.fs.writeRecord(l.journal, journalMagic, j); err != nil {
		return err
	}
	return l.commit(j, false, false)
}

func (j ledgerJournal) validate(pools [2]pool) error {
	return j.validateBlock(pools, legacyBlockSize)
}

func (j ledgerJournal) validateBlock(pools [2]pool, blockSize uint64) error {
	if j.Namespace == ([16]byte{}) {
		return stateError(ErrStateCorrupt, "journal namespace identity", nil)
	}
	if err := validateState(j.To, pools); err != nil {
		return err
	}
	valid := false
	switch j.Phase {
	case journalClean:
		valid = j.From == (ledgerState{})
	case journalInitial:
		valid = j.From == (ledgerState{}) && j.To == (ledgerState{Prefixes: poolIdentity(pools)})
	case journalMigrate:
		valid = j.From == j.To
	case journalUpdate:
		if err := validateState(j.From, pools); err != nil {
			return err
		}
		next := j.From
		if next.Generation != ^uint64(0) {
			next.Generation++
			valid = j.To == next
		}
		for i, p := range pools {
			next = j.From
			if p.last > 0 && next.High[i] < p.last-1 {
				next.High[i] = reservationEnd(next.High[i], p.last, blockSize)
				valid = valid || j.To == next
			}
		}
	}
	if !valid {
		return stateError(ErrStateConsistency, "invalid journal transition", nil)
	}
	return nil
}

func readCopy(path string, allowMissing bool) (anchoredState, error) {
	raw, err := readRecord(path)
	if allowMissing && errors.Is(err, ErrStateMissing) {
		return anchoredState{}, nil
	}
	if err != nil {
		return anchoredState{}, err
	}
	return decodeCopy(path, raw)
}

func decodeCopy(path string, raw []byte) (anchoredState, error) {
	var copy anchoredState
	if hasMagic(raw, stateMagic) {
		if err := decodeRecord(path, raw, stateMagic, &copy); err != nil {
			return anchoredState{}, err
		}
		if copy.Namespace == ([16]byte{}) {
			return anchoredState{}, stateError(ErrStateCorrupt, "missing copy namespace identity", nil)
		}
		return copy, nil
	}
	err := decodeRecord(path, raw, "", &copy.State)
	if err == nil && copy == (anchoredState{}) {
		err = stateError(ErrStateCorrupt, "empty legacy copy", nil)
	}
	return copy, err
}

func (l *ledger) replay(j ledgerJournal, recovering bool) error {
	ledgerCopy, err := readCopy(l.path, j.Phase == journalInitial)
	if err != nil {
		return err
	}
	anchor, err := readCopy(l.path+".anchor", j.Phase == journalInitial)
	if err != nil {
		return err
	}
	to := anchoredState{Namespace: j.Namespace, State: j.To}
	for _, copy := range []anchoredState{ledgerCopy, anchor} {
		if copy.Namespace != ([16]byte{}) && copy.Namespace != j.Namespace {
			return stateError(ErrStateNamespace, "journal and copy identity", nil)
		}
		if copy != (anchoredState{}) && copy.State.Prefixes != j.To.Prefixes {
			return stateError(ErrStateNamespace, "copy pool prefixes", nil)
		}
	}
	ledgerCurrent, anchorCurrent := ledgerCopy == to, anchor == to
	if j.Phase == journalClean {
		if !ledgerCurrent || !anchorCurrent {
			return stateError(ErrStateConsistency, "copies differ from committed journal", nil)
		}
		l.state, l.namespace = j.To, j.Namespace
		return nil
	}
	from := anchoredState{State: j.From}
	if j.Phase == journalUpdate {
		from.Namespace = j.Namespace
	}
	if (!ledgerCurrent && ledgerCopy != from) || (!anchorCurrent && anchor != from) ||
		(ledgerCurrent && !anchorCurrent) {
		return stateError(ErrStateConsistency, "copies differ from ordered journal transition", nil)
	}
	if recovering {
		// A prior rename can be visible even when its directory fsync failed.
		// Reinstate publication barriers before trusting those visible names.
		for _, dir := range []string{filepath.Dir(l.journal), filepath.Dir(l.path)} {
			if err := syncDirectory(dir); err != nil {
				return stateError(ErrStateStorage, "recovery barrier", err)
			}
		}
	}
	return l.commit(j, ledgerCurrent, anchorCurrent)
}

func (l *ledger) commit(j ledgerJournal, ledgerCurrent, anchorCurrent bool) error {
	to := anchoredState{Namespace: j.Namespace, State: j.To}
	if !anchorCurrent {
		if err := l.fs.writeRecord(l.path+".anchor", stateMagic, to); err != nil {
			return err
		}
	}
	if !ledgerCurrent {
		if err := l.fs.writeRecord(l.path, stateMagic, to); err != nil {
			return err
		}
	}
	receipt := ledgerJournal{Phase: journalClean, Namespace: j.Namespace, To: j.To}
	if err := l.fs.writeRecord(l.journal, journalMagic, receipt); err != nil {
		return err
	}
	l.state, l.namespace = j.To, j.Namespace
	return nil
}
