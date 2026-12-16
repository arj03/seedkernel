// The `__fs` primitive: whole files by path (WASM/services/fs-files.ts RawFiles). The key
// store a node keeps in them is shared JS; this is only the OS underneath.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"seedkernel/qjs"
)

// writeFileAtomic writes b via a sibling temp file and rename, so a crash leaves the old
// file or the new one, and perhaps the temp, whose name starts with `~`. CreateTemp makes it
// 0600: readable by this user alone. durable flushes the file before the rename and, as
// best it can, the directory after it, so a power loss cannot undo the write either (RawFiles.write,
// services/fs-files.ts); without it the write is atomic but not fsynced.
func writeFileAtomic(path string, b []byte, durable bool) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "~"+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(b)
	if err == nil && durable {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	// The rename is the directory's change, flushed as best it can be: the file is in place
	// whatever this answers, and Windows cannot open a directory to flush it.
	if durable && runtime.GOOS != "windows" {
		if d, err := os.Open(dir); err == nil {
			d.Sync()
			d.Close()
		}
	}
	return nil
}

// exposeFs installs `__fs`, typed in host/abi.ts.
func exposeFs(qc *qjs.Context) {
	o := qc.NewObject()
	o.SetPropertyStr("mkdir", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		return qjs.Value{}, os.MkdirAll(args[0].String(), 0o755)
	}))
	// readAt reads up to length bytes from offset (RawFiles.readRange), or with a limit of
	// zero or more the whole file, which must be a regular one of at most limit bytes
	// (RawFiles.read). Only absence maps to null; every other failure throws.
	readAt := func(qc *qjs.Context, path string, offset, length, limit int64) (qjs.Value, error) {
		f, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			return qc.NewNull(), nil
		} else if err != nil {
			return qjs.Value{}, err
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return qjs.Value{}, err
		}
		if limit >= 0 {
			// Refused before it is read, so a file planted in the store cannot become a host
			// allocation.
			if !fi.Mode().IsRegular() || fi.Size() > limit {
				return qjs.Value{}, fmt.Errorf("%s: not a regular file of at most %d bytes", path, limit)
			}
			length = fi.Size()
		}
		b := make([]byte, max(0, min(length, fi.Size()-offset)))
		n, err := f.ReadAt(b, offset)
		if err != nil && !errors.Is(err, io.EOF) {
			return qjs.Value{}, err
		}
		return qc.NewArrayBuffer(b[:n]), nil
	}
	o.SetPropertyStr("read", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		return readAt(qc, args[0].String(), 0, 0, args[1].Int64())
	}))
	o.SetPropertyStr("readRange", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		return readAt(qc, args[0].String(), args[1].Int64(), args[2].Int64(), -1)
	}))
	o.SetPropertyStr("write", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		// Bytes borrowed last (qjs.Value.View).
		path := args[0].String()
		durable := len(args) > 2 && args[2].Int32() != 0
		b, err := args[1].View()
		if err != nil {
			return qjs.Value{}, err
		}
		return qjs.Value{}, writeFileAtomic(path, b, durable)
	}))
	o.SetPropertyStr("append", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		// Only the new bytes are written: a crash can leave part of them, never change what
		// was there (RawFiles.append). Bytes borrowed last (qjs.Value.View).
		path := args[0].String()
		b, err := args[1].View()
		if err != nil {
			return qjs.Value{}, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err != nil {
			return qjs.Value{}, err
		}
		_, err = f.Write(b)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		return qjs.Value{}, err
	}))
	o.SetPropertyStr("remove", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		return qc.NewBool(os.Remove(args[0].String()) == nil), nil
	}))
	o.SetPropertyStr("size", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		fi, err := os.Stat(args[0].String())
		if err != nil || !fi.Mode().IsRegular() {
			return qc.NewInt32(-1), nil
		}
		return qc.NewInt64(fi.Size()), nil
	}))
	o.SetPropertyStr("list", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		entries, err := os.ReadDir(args[0].String())
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return qjs.Value{}, err
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if !e.IsDir() {
				names = append(names, e.Name())
			}
		}
		// \n-joined; a key cannot contain '\n'.
		return qc.NewString(strings.Join(names, "\n")), nil
	}))
	o.SetPropertyStr("available", qc.Function(func(qc *qjs.Context, args []qjs.Value) (qjs.Value, error) {
		// No portable free-disk figure.
		return qc.NewInt32(-1), nil
	}))
	qc.Global().SetPropertyStr("__fs", o)
}
