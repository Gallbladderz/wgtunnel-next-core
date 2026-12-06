package fakeip

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

const (
	stableJournalMagic = "FIP3J\n"
	stableCopyMagic    = "FIP3S\n"
	stableBlockSize    = 16 // Fixed by FIP3. FIP2 transitions still replay at 64.
)

type stableJournal struct {
	ledgerJournal
	Catalog [sha256.Size]byte
	Header  []byte `json:",omitempty"` // Only present while migrating.
}

type stableCopy struct {
	anchoredState
	Catalog [sha256.Size]byte
}

func hasMagic(raw []byte, magic string) bool {
	return strings.HasPrefix(string(raw), magic)
}

func (l *ledger) catalogPath() string {
	return filepath.Join(filepath.Dir(l.path), "bindings.catalog")
}

func (l *ledger) upgradeCatalog() error {
	path := l.catalogPath()
	if _, err := os.Lstat(path); err == nil {
		return stateError(ErrStateConsistency, "catalog without migration intent", nil)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fileError(path, err)
	}
	header, err := newCatalogHeader(l.namespace)
	if err != nil {
		return err
	}
	j := stableJournal{
		ledgerJournal: ledgerJournal{Phase: journalMigrate, Namespace: l.namespace, From: l.state, To: l.state},
		Catalog:       sha256.Sum256(header), Header: header,
	}
	if err := l.fs.writeRecord(l.journal, stableJournalMagic, j); err != nil {
		return err
	}
	return l.finishCatalogMigration(j, false, false)
}

func readStableCopy(path string) (stableCopy, error) {
	raw, err := readRecord(path)
	if err != nil {
		return stableCopy{}, err
	}
	if hasMagic(raw, stableCopyMagic) {
		var copy stableCopy
		err := decodeRecord(path, raw, stableCopyMagic, &copy)
		return copy, err
	}
	if !hasMagic(raw, stateMagic) {
		return stableCopy{}, stateError(ErrStateCorrupt, filepath.Base(path), nil)
	}
	copy, err := decodeCopy(path, raw)
	return stableCopy{anchoredState: copy}, err
}

func (l *ledger) replayStable(raw []byte, pools [2]pool) error {
	var j stableJournal
	if err := decodeRecord(l.journal, raw, stableJournalMagic, &j); err != nil {
		return err
	}
	if err := j.validateBlock(pools, stableBlockSize); err != nil {
		return err
	}
	if j.Catalog == ([sha256.Size]byte{}) || j.Phase == journalInitial ||
		(j.Phase != journalMigrate && j.Header != nil) {
		return stateError(ErrStateCorrupt, "catalog journal identity", nil)
	}
	copy, err := readStableCopy(l.path)
	if err != nil {
		return err
	}
	anchor, err := readStableCopy(l.path + ".anchor")
	if err != nil {
		return err
	}
	to := stableCopy{anchoredState{j.Namespace, j.To}, j.Catalog}
	current, anchored := copy == to, anchor == to
	if j.Phase == journalClean {
		if !current || !anchored {
			return stateError(ErrStateConsistency, "copies differ from committed stable journal", nil)
		}
		l.setStableState(j)
		return nil
	}
	from := stableCopy{anchoredState{j.Namespace, j.From}, j.Catalog}
	if j.Phase == journalMigrate {
		from.Catalog = [sha256.Size]byte{}
	}
	if (!current && copy != from) || (!anchored && anchor != from) || (current && !anchored) {
		return stateError(ErrStateConsistency, "copies differ from ordered stable transition", nil)
	}
	for _, dir := range []string{filepath.Dir(l.journal), filepath.Dir(l.path)} {
		if err := syncDirectory(dir); err != nil {
			return stateError(ErrStateStorage, "stable recovery barrier", err)
		}
	}
	l.recovered = true
	if j.Phase == journalMigrate {
		return l.finishCatalogMigration(j, current, anchored)
	}
	return l.commitStable(j, current, anchored)
}

func (l *ledger) finishCatalogMigration(j stableJournal, current, anchored bool) error {
	if err := validateCatalogHeader(j.Header, j.Namespace, j.Catalog); err != nil {
		return err
	}
	path := l.catalogPath()
	// The final name is published atomically. A visible file during migration
	// must be exactly the immutable, empty catalog authorized by the intent.
	raw, err := readRecord(path)
	if errors.Is(err, ErrStateMissing) && !anchored {
		if err := l.fs.replace(path, j.Header); err != nil {
			return fileError(path, err)
		}
	} else if err != nil {
		return err
	} else if string(raw) != string(j.Header) {
		return stateError(ErrStateConsistency, "catalog differs from migration header", nil)
	}
	return l.commitStable(j, current, anchored)
}

func (l *ledger) commitStable(j stableJournal, current, anchored bool) error {
	to := stableCopy{anchoredState{j.Namespace, j.To}, j.Catalog}
	if !anchored {
		if err := l.fs.writeRecord(l.path+".anchor", stableCopyMagic, to); err != nil {
			return err
		}
	}
	if !current {
		if err := l.fs.writeRecord(l.path, stableCopyMagic, to); err != nil {
			return err
		}
	}
	receipt := stableJournal{ledgerJournal: ledgerJournal{Phase: journalClean, Namespace: j.Namespace, To: j.To}, Catalog: j.Catalog}
	if err := l.fs.writeRecord(l.journal, stableJournalMagic, receipt); err != nil {
		return err
	}
	l.setStableState(j)
	return nil
}

func (l *ledger) setStableState(j stableJournal) {
	l.state, l.namespace, l.catalogID = j.To, j.Namespace, j.Catalog
}
