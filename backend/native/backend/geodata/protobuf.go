package geodata

import (
	"fmt"
)

const maxGroupDepth = 16

type wireField struct {
	number int32
	wire   uint8
	value  uint64
	bytes  []byte
}

type fieldBudget struct {
	remaining int
	limit     int
}

type wireDecoder struct {
	data   []byte
	offset int
	budget *fieldBudget
}

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformedProtobuf, fmt.Sprintf(format, args...))
}

func consumeVarint(data []byte) (uint64, int, error) {
	var value uint64
	for i := 0; i < 10; i++ {
		if i >= len(data) {
			return 0, 0, malformed("truncated varint")
		}
		b := data[i]
		if i == 9 && b > 1 {
			return 0, 0, malformed("varint overflow")
		}
		value |= uint64(b&0x7f) << (7 * i)
		if b&0x80 == 0 {
			return value, i + 1, nil
		}
	}
	return 0, 0, malformed("varint overflow")
}

func consumeTag(data []byte) (int32, uint8, int, error) {
	tag, n, err := consumeVarint(data)
	if err != nil {
		return 0, 0, 0, err
	}
	number := tag >> 3
	wire := uint8(tag & 7)
	if number == 0 || number > 1<<29-1 {
		return 0, 0, 0, malformed("invalid field number %d", number)
	}
	if wire == 6 || wire == 7 {
		return 0, 0, 0, malformed("invalid wire type %d", wire)
	}
	return int32(number), wire, n, nil
}

func useFieldBudget(budget *fieldBudget) error {
	if budget.remaining <= 0 {
		return &LimitError{Resource: "protobuf fields", Limit: int64(budget.limit)}
	}
	budget.remaining--
	return nil
}

func consumeValue(data []byte, number int32, wire uint8, depth int, budget *fieldBudget) (wireField, int, error) {
	field := wireField{number: number, wire: wire}
	switch wire {
	case 0:
		value, n, err := consumeVarint(data)
		if err != nil {
			return wireField{}, 0, err
		}
		field.value = value
		return field, n, nil
	case 1:
		if len(data) < 8 {
			return wireField{}, 0, malformed("truncated fixed64 field")
		}
		return field, 8, nil
	case 2:
		length, n, err := consumeVarint(data)
		if err != nil {
			return wireField{}, 0, err
		}
		if length > uint64(len(data)-n) {
			return wireField{}, 0, malformed("truncated length-delimited field")
		}
		end := n + int(length)
		field.bytes = data[n:end]
		return field, end, nil
	case 3:
		if depth >= maxGroupDepth {
			return wireField{}, 0, &LimitError{Resource: "protobuf group depth", Limit: maxGroupDepth}
		}
		n, err := consumeGroup(data, number, depth+1, budget)
		return field, n, err
	case 4:
		return wireField{}, 0, malformed("unexpected end group")
	case 5:
		if len(data) < 4 {
			return wireField{}, 0, malformed("truncated fixed32 field")
		}
		return field, 4, nil
	default:
		return wireField{}, 0, malformed("invalid wire type %d", wire)
	}
}

func consumeGroup(data []byte, parent int32, depth int, budget *fieldBudget) (int, error) {
	offset := 0
	for offset < len(data) {
		number, wire, tagBytes, err := consumeTag(data[offset:])
		if err != nil {
			return 0, err
		}
		if err := useFieldBudget(budget); err != nil {
			return 0, err
		}
		offset += tagBytes
		if wire == 4 {
			if number != parent {
				return 0, malformed("mismatched end group")
			}
			return offset, nil
		}
		_, valueBytes, err := consumeValue(data[offset:], number, wire, depth, budget)
		if err != nil {
			return 0, err
		}
		offset += valueBytes
	}
	return 0, malformed("unterminated group")
}

func (d *wireDecoder) next() (wireField, bool, error) {
	if d.offset == len(d.data) {
		return wireField{}, false, nil
	}
	if d.offset > len(d.data) {
		return wireField{}, false, malformed("decoder offset out of bounds")
	}
	number, wire, tagBytes, err := consumeTag(d.data[d.offset:])
	if err != nil {
		return wireField{}, false, err
	}
	if err := useFieldBudget(d.budget); err != nil {
		return wireField{}, false, err
	}
	d.offset += tagBytes
	field, valueBytes, err := consumeValue(d.data[d.offset:], number, wire, 0, d.budget)
	if err != nil {
		return wireField{}, false, err
	}
	d.offset += valueBytes
	return field, true, nil
}

func expectWire(field wireField, wire uint8) error {
	if field.wire != wire {
		return malformed("field %d has wire type %d, want %d", field.number, field.wire, wire)
	}
	return nil
}
