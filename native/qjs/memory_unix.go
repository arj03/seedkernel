//go:build unix

package qjs

import "syscall"

// reserve maps n bytes of address space that are unusable until committed.
func reserve(n uint64) ([]byte, error) {
	return syscall.Mmap(-1, 0, int(n), syscall.PROT_NONE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
}

// commit makes b usable; a page is backed when first touched.
func commit(b []byte) error { return syscall.Mprotect(b, syscall.PROT_READ|syscall.PROT_WRITE) }

func unreserve(b []byte) { _ = syscall.Munmap(b) }
