package geodata

import (
	"encoding/binary"
	"net/netip"
)

func testVarint(value uint64) []byte {
	var out [10]byte
	n := binary.PutUvarint(out[:], value)
	return append([]byte(nil), out[:n]...)
}

func testTag(number int, wire uint8) []byte {
	return testVarint(uint64(number<<3) | uint64(wire))
}

func testVarintField(number int, value uint64) []byte {
	out := testTag(number, 0)
	return append(out, testVarint(value)...)
}

func testBytesField(number int, value []byte) []byte {
	out := testTag(number, 2)
	out = append(out, testVarint(uint64(len(value)))...)
	return append(out, value...)
}

func testStringField(number int, value string) []byte {
	return testBytesField(number, []byte(value))
}

func testFixed32Field(number int, value uint32) []byte {
	out := testTag(number, 5)
	return binary.LittleEndian.AppendUint32(out, value)
}

func testFixed64Field(number int, value uint64) []byte {
	out := testTag(number, 1)
	return binary.LittleEndian.AppendUint64(out, value)
}

func testGroup(number int, fields ...[]byte) []byte {
	out := testTag(number, 3)
	for _, field := range fields {
		out = append(out, field...)
	}
	return append(out, testTag(number, 4)...)
}

func testMessage(fields ...[]byte) []byte {
	var out []byte
	for _, field := range fields {
		out = append(out, field...)
	}
	return out
}

func testList(entries ...[]byte) []byte {
	out := make([]byte, 0)
	for _, entry := range entries {
		out = append(out, testBytesField(1, entry)...)
	}
	return out
}

func testCIDR(ip []byte, prefix uint64) []byte {
	return testMessage(testBytesField(1, ip), testVarintField(2, prefix))
}

func testAddrCIDR(address string, prefix int) []byte {
	addr := netip.MustParseAddr(address)
	return testCIDR(addr.AsSlice(), uint64(prefix))
}

func testGeoIPEntry(code string, inverse bool, cidrs ...[]byte) []byte {
	fields := [][]byte{testStringField(1, code)}
	for _, cidr := range cidrs {
		fields = append(fields, testBytesField(2, cidr))
	}
	if inverse {
		fields = append(fields, testVarintField(3, 1))
	}
	return testMessage(fields...)
}

func testAttribute(key string, kind AttributeKind, value uint64) []byte {
	fields := [][]byte{testStringField(1, key)}
	switch kind {
	case AttributeBool:
		fields = append(fields, testVarintField(2, value))
	case AttributeInt:
		fields = append(fields, testVarintField(3, value))
	}
	return testMessage(fields...)
}

func testDomain(kind DomainType, value string, attributes ...[]byte) []byte {
	fields := [][]byte{testVarintField(1, uint64(kind)), testStringField(2, value)}
	for _, attribute := range attributes {
		fields = append(fields, testBytesField(3, attribute))
	}
	return testMessage(fields...)
}

func testGeoSiteEntry(code string, domains ...[]byte) []byte {
	fields := [][]byte{testStringField(1, code)}
	for _, domain := range domains {
		fields = append(fields, testBytesField(2, domain))
	}
	return testMessage(fields...)
}

func testUnknownFields() []byte {
	return testMessage(
		testVarintField(90, 123456),
		testBytesField(91, []byte("unknown")),
		testFixed32Field(92, 42),
		testFixed64Field(93, 43),
		testGroup(94, testVarintField(1, 1), testBytesField(2, []byte("group"))),
	)
}
