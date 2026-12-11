package qjs

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// reserve reserves n bytes of address space that are unusable until committed.
func reserve(n uint64) ([]byte, error) {
	p, err := windows.VirtualAlloc(0, uintptr(n), windows.MEM_RESERVE, windows.PAGE_NOACCESS)
	if err != nil {
		return nil, err
	}
	// Outside the Go heap, so the address is not one the garbage collector tracks.
	return unsafe.Slice((*byte)(unsafe.Add(nil, p)), n), nil
}

// commit makes b usable; a page is backed when first touched.
func commit(b []byte) error {
	_, err := windows.VirtualAlloc(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), windows.MEM_COMMIT, windows.PAGE_READWRITE)
	return err
}

func unreserve(b []byte) {
	_ = windows.VirtualFree(uintptr(unsafe.Pointer(&b[0])), 0, windows.MEM_RELEASE)
}
