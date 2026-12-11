package qjs

import (
	"context"
	"fmt"

	"github.com/tetratelabs/wazero/experimental"
)

// ReservedMemory returns ctx for instantiating one module whose memory is reserved at its
// largest size and committed as it grows, and the function that unmaps it. Left to wazero, a
// memory is a Go slice that a grow past its capacity reallocates: the whole memory copied
// into fresh pages that fault in, a quarter of a node's CPU on its first transfer.
//
// A deadline can close a module while its owner still reads the memory, so wazero's Free is
// ignored and the owner calls release when it closes the instance.
func ReservedMemory(ctx context.Context) (_ context.Context, release func()) {
	var mem []byte
	return experimental.WithMemoryAllocator(ctx, experimental.MemoryAllocatorFunc(
			func(_, limit uint64) experimental.LinearMemory {
				b, err := reserve(limit)
				if err != nil {
					panic(fmt.Sprintf("reserve %d bytes of wasm memory: %v", limit, err))
				}
				mem = b
				return &reservedMemory{buf: b}
			})),
		func() {
			if mem != nil {
				unreserve(mem)
				mem = nil
			}
		}
}

// reservedMemory is a linear memory over a reserved range, usable up to `committed` bytes.
type reservedMemory struct {
	buf       []byte
	committed int
}

func (m *reservedMemory) Reallocate(size uint64) []byte {
	if size > uint64(len(m.buf)) {
		return nil
	}
	if n := int(size); n > m.committed {
		if commit(m.buf[m.committed:n]) != nil {
			return nil
		}
		m.committed = n
	}
	return m.buf[:size:size]
}

func (*reservedMemory) Free() {}
