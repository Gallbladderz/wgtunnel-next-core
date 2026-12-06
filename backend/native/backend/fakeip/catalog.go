package fakeip

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
)

const (
	catalogMagic      = "FIP3B\n"
	catalogHeaderSize = len(catalogMagic) + 16 + 16 + sha256.Size
	catalogRecordSize = 1 + 8 + sha256.Size + sha256.Size
	maxIPv4Bindings   = (1 << 17) - 3 // Default pool minus its edges and virtual DNS.
	maxIPv6Bindings   = 1 << 16
	maxCatalogBytes   = catalogHeaderSize + (maxIPv4Bindings+maxIPv6Bindings)*catalogRecordSize
)

type bindingCatalog struct {
	file      *os.File
	fs        stateFS
	key, tail [sha256.Size]byte
	offsets   [2]map[[sha256.Size]byte]uint64
	last      [2]uint64
	count     [2]int
	capacity  [2]int
	sequence  uint64
}

func newCatalogHeader(namespace [16]byte) ([]byte, error) {
	header := make([]byte, catalogHeaderSize)
	copy(header, catalogMagic)
	copy(header[len(catalogMagic):], namespace[:])
	if _, err := rand.Read(header[len(catalogMagic)+len(namespace):]); err != nil {
		return nil, stateError(ErrStateStorage, "catalog identity and key", err)
	}
	return header, nil
}

func validateCatalogHeader(header []byte, namespace [16]byte, identity [sha256.Size]byte) error {
	if len(header) != catalogHeaderSize || !hasMagic(header, catalogMagic) {
		return stateError(ErrStateCorrupt, "catalog header", nil)
	}
	if [16]byte(header[len(catalogMagic):]) != namespace {
		return stateError(ErrStateNamespace, "catalog namespace", nil)
	}
	if sha256.Sum256(header) != identity {
		return stateError(ErrStateCorrupt, "catalog header identity", nil)
	}
	return nil
}

func catalogLimits(pools [2]pool, reserved map[netip.Addr]struct{}) (limits [2]int) {
	for i, ceiling := range [2]uint64{maxIPv4Bindings, maxIPv6Bindings} {
		p := pools[i]
		if p.last > 0 {
			limits[i] = int(min(ceiling, usableOffsets(p, 1, reserved)))
		}
	}
	return limits
}

func openCatalog(l *ledger, pools [2]pool, reserved map[netip.Addr]struct{}) (_ *bindingCatalog, err error) {
	path := l.catalogPath()
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fileError(path, err)
	}
	limits := catalogLimits(pools, reserved)
	bodySize := info.Size() - int64(catalogHeaderSize)
	if !info.Mode().IsRegular() || bodySize < 0 || info.Size() > int64(maxCatalogBytes) ||
		bodySize%catalogRecordSize != 0 || bodySize/catalogRecordSize > int64(limits[0]+limits[1]) {
		return nil, stateError(ErrStateCorrupt, "catalog size or incomplete record", nil)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND, 0)
	if err != nil {
		return nil, fileError(path, err)
	}
	defer func() {
		if err != nil {
			f.Close()
		}
	}()
	reader := bufio.NewReader(io.LimitReader(f, info.Size()+1))
	var header [catalogHeaderSize]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, catalogReadError(err)
	}
	if err := validateCatalogHeader(header[:], l.namespace, l.catalogID); err != nil {
		return nil, err
	}
	c := &bindingCatalog{file: f, fs: l.fs, tail: l.catalogID, capacity: limits,
		key: [sha256.Size]byte(header[catalogHeaderSize-sha256.Size:])}
	for i := range c.offsets {
		c.offsets[i] = make(map[[sha256.Size]byte]uint64)
	}
	var record [catalogRecordSize]byte
	for n := bodySize / catalogRecordSize; n > 0; n-- {
		if _, err := io.ReadFull(reader, record[:]); err != nil {
			return nil, catalogReadError(err)
		}
		family, offset, digest, checksum := int(record[0]), binary.BigEndian.Uint64(record[1:]),
			[sha256.Size]byte(record[9:]), [sha256.Size]byte(record[9+sha256.Size:])
		if family >= len(pools) || c.count[family] >= c.capacity[family] ||
			offset <= c.last[family] || offset >= pools[family].last || offset > l.state.High[family] ||
			checksum != c.checksum(record[:9+sha256.Size]) {
			return nil, stateError(ErrStateCorrupt, "catalog record bounds or chain", nil)
		}
		if _, excluded := reserved[pools[family].at(offset)]; excluded || c.offsets[family][digest] != 0 {
			return nil, stateError(ErrStateCorrupt, "catalog reserved offset or duplicate digest", nil)
		}
		c.remember(family, offset, digest, checksum)
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		if err != nil {
			return nil, catalogReadError(err)
		}
		return nil, stateError(ErrStateCorrupt, "catalog changed during open", nil)
	}
	// Process death can leave a complete, readable record before its Sync.
	// Establish durability before letting fresh DNS reactivate such a binding.
	if err := f.Sync(); err != nil {
		return nil, fileError(path, err)
	}
	return c, nil
}

func catalogReadError(err error) error {
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return stateError(ErrStateCorrupt, "incomplete catalog", nil)
	}
	return stateError(ErrStateStorage, "read catalog", err)
}

func (c *bindingCatalog) digest(family int, canonical string) (digest [sha256.Size]byte) {
	mac := hmac.New(sha256.New, c.key[:])
	mac.Write([]byte{3, byte(family)}) // Fixed-width version and family, then canonical DNS name.
	io.WriteString(mac, canonical)
	mac.Sum(digest[:0])
	return digest
}

func (c *bindingCatalog) checksum(body []byte) [sha256.Size]byte {
	// The previous digest and the sequence are implicit at the fixed-size
	// record position. A missing complete suffix is handled by the ledger.
	var input [sha256.Size + 8 + 9 + sha256.Size]byte
	copy(input[:], c.tail[:])
	binary.BigEndian.PutUint64(input[sha256.Size:], c.sequence+1)
	copy(input[sha256.Size+8:], body)
	return sha256.Sum256(input[:])
}

func (c *bindingCatalog) remember(family int, offset uint64, digest, checksum [sha256.Size]byte) {
	c.offsets[family][digest] = offset
	c.last[family], c.tail = offset, checksum
	c.count[family]++
	c.sequence++
}

func (c *bindingCatalog) append(family int, offset uint64, digest [sha256.Size]byte) error {
	var record [catalogRecordSize]byte
	record[0] = byte(family)
	binary.BigEndian.PutUint64(record[1:], offset)
	copy(record[9:], digest[:])
	checksum := c.checksum(record[:9+sha256.Size])
	copy(record[9+sha256.Size:], checksum[:])
	path := c.file.Name()
	if err := c.fs.checkpoint(path, "append"); err != nil {
		return fileError(path, err)
	}
	if _, err := c.file.Write(record[:]); err != nil {
		return fileError(path, err)
	}
	if err := c.fs.checkpoint(path, "sync-append"); err != nil {
		return fileError(path, err)
	}
	if err := c.file.Sync(); err != nil {
		return fileError(path, err)
	}
	if err := c.fs.checkpoint(path, "appended"); err != nil {
		return fileError(path, err)
	}
	c.remember(family, offset, digest, checksum)
	return nil
}
