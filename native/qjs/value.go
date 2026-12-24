package qjs

import (
	"errors"
	"math"
	"strings"
)

// Context is a QuickJS execution context bound to a Runtime.
type Context struct {
	rt     *Runtime
	handle uint64 // JSContext*
	global Value

	// Lent resolves an object that stands for bytes held elsewhere (View). Optional.
	Lent func(engine, ptr, length uint32) ([]byte, error)
}

// Value wraps a NaN-boxed JSValue (uint64) plus its context. It is passed by value, so
// making one never allocates. The zero Value is "no value": a Go function answering it
// answers undefined, SetPropertyStr skips it and Free ignores it.
type Value struct {
	c   *Context
	raw uint64
}

func (c *Context) value(raw uint64) Value { return Value{c: c, raw: raw} }

// callV dispatches a wasm export and wraps the i64 result as a Value.
func (c *Context) callV(name string, args ...uint64) Value {
	return c.value(c.rt.call(name, args...))
}

// Free releases the JSValue reference, and clears v so a second Free is a no-op.
func (v *Value) Free() {
	if v.c == nil || v.raw == 0 {
		return
	}
	// Immediates hold no reference, and a closed runtime has nothing left to free.
	if !v.isInt() && !v.IsUndefined() && !v.IsNull() && v.c.rt.Alive() {
		v.c.rt.call("QJS_FreeValue", v.c.handle, v.raw)
	}
	v.raw = 0
}

// Dup retains an extra reference, so a value can outlive the call that handed it over.
// Free the result once.
func (v Value) Dup() Value {
	if v.c == nil {
		return Value{}
	}
	return v.c.callV("QJS_DupValue", v.c.handle, v.raw)
}

// ── Context constructors ──────────────────────────────────────────────────────

func (c *Context) Global() Value {
	if c.global.c == nil {
		c.global = c.callV("JS_GetGlobalObject", c.handle)
	}
	return c.global
}

func (c *Context) NewObject() Value    { return c.callV("JS_NewObject", c.handle) }
func (c *Context) NewNull() Value      { return c.value(c.rt.null) }
func (c *Context) NewUndefined() Value { return c.value(c.rt.undefined) }

func (c *Context) NewBool(b bool) Value {
	n := uint64(0)
	if b {
		n = 1
	}
	return c.callV("QJS_NewBool", c.handle, n)
}

func (c *Context) NewInt32(v int32) Value {
	if c.rt.fastInt {
		return c.value(uint64(uint32(v)))
	}
	return c.callV("QJS_NewInt32", c.handle, uint64(uint32(v)))
}

func (c *Context) NewInt64(v int64) Value {
	if v == int64(int32(v)) {
		return c.NewInt32(int32(v))
	}
	return c.callV("QJS_NewInt64", c.handle, uint64(v))
}

// NewFloat64 makes a JS number; the double crosses as its bits. An integral value in int32
// range is the same number as an int, so it is made as one.
func (c *Context) NewFloat64(f float64) Value {
	if f == float64(int32(f)) && !(f == 0 && math.Signbit(f)) {
		return c.NewInt32(int32(f))
	}
	return c.callV("QJS_NewFloat64", c.handle, math.Float64bits(f))
}

// isInt reports whether v is an int immediate, which Go decodes without the engine: tag 0
// in the high word under NaN boxing (New checks this build boxes them so).
func (v Value) isInt() bool { return v.c.rt.fastInt && v.raw>>32 == 0 }

// NewString makes a JS string from s; it crosses with its length, so NULs survive.
func (c *Context) NewString(s string) Value {
	ptr := c.rt.writeCStr(s)
	defer c.rt.freeAt(ptr)
	return c.callV("QJS_NewString", c.handle, ptr, uint64(len(s)))
}

// NewArrayBuffer creates a JS ArrayBuffer holding a copy of b. On allocation failure it
// returns the exception value with the error left pending.
func (c *Context) NewArrayBuffer(b []byte) Value {
	v := c.callV("QJS_NewArrayBuffer", c.handle, uint64(len(b)))
	if len(b) > 0 {
		if addr, _, err := v.window(); err == nil {
			c.rt.mem.Write(addr, b)
		}
	}
	return v
}

// Function wraps a Go func as a JS function, dispatched through env.callGo.
func (c *Context) Function(fn goFunc) Value {
	id := len(c.rt.funcs)
	c.rt.funcs = append(c.rt.funcs, fn)
	return c.callV("QJS_NewFunction", c.handle, uint64(id))
}

// ── Value properties / conversions ────────────────────────────────────────────

func (v Value) SetPropertyStr(name string, val Value) {
	if val.c == nil {
		return
	}
	ptr := v.c.rt.writeCStr(name)
	defer v.c.rt.freeAt(ptr)
	v.c.rt.call("JS_SetPropertyStr", v.c.handle, v.raw, ptr, val.raw)
}

func (v Value) GetPropertyStr(name string) Value {
	ptr := v.c.rt.writeCStr(name)
	defer v.c.rt.freeAt(ptr)
	return v.c.callV("JS_GetPropertyStr", v.c.handle, v.raw, ptr)
}

// String renders the value as a string, or "" if the conversion throws; the shim clears
// the exception so it cannot fail the next call. Int64 and Int32 answer 0 the same way.
// The copy is released with JS_FreeCString, never free: it points into a retained JSString.
func (v Value) String() string {
	r := v.c.rt
	packed := r.call("QJS_ToCString", v.c.handle, v.raw)
	if packed == 0 {
		return ""
	}
	addr, size := uint32(packed>>32), uint32(packed)
	buf, _ := r.mem.Read(addr, size)
	s := string(buf)
	r.call("JS_FreeCString", v.c.handle, uint64(addr))
	return s
}

func (v Value) Int64() int64 {
	if v.isInt() {
		return int64(int32(uint32(v.raw)))
	}
	return int64(v.c.rt.call("QJS_ToInt64", v.c.handle, v.raw))
}

func (v Value) Int32() int32 {
	if v.isInt() {
		return int32(uint32(v.raw))
	}
	return int32(uint32(v.c.rt.call("QJS_ToInt32", v.c.handle, v.raw)))
}

func (v Value) boolCall(name string, args ...uint64) bool {
	return int32(v.c.rt.call(name, args...)) != 0
}

// IsUndefined and IsNull compare the tag in a NaN-boxed JSValue's high word.
func (v Value) IsUndefined() bool { return v.raw>>32 == v.c.rt.undefined>>32 }
func (v Value) IsNull() bool      { return v.raw>>32 == v.c.rt.null>>32 }
func (v Value) IsObject() bool    { return v.boolCall("QJS_IsObject", v.raw) }

// ── bytes ─────────────────────────────────────────────────────────────────────

// window resolves an ArrayBuffer or a TypedArray to the storage it covers (QJS_GetBytes),
// which is live memory, valid only until JS next runs.
func (v Value) window() (addr, size uint32, err error) {
	switch packed := v.c.rt.call("QJS_GetBytes", v.c.handle, v.raw); packed {
	case math.MaxUint64:
		return 0, 0, v.c.exception()
	case math.MaxUint64 - 1:
		return 0, 0, errNotBytes
	default:
		return uint32(packed >> 32), uint32(packed), nil
	}
}

var errNotBytes = errors.New("qjs: expected an ArrayBuffer or a TypedArray")

// Bytes copies out the bytes of an ArrayBuffer or TypedArray. The shape comes from the
// engine's internal slots, so no JS runs; anything else is refused and the error cleared.
func (v Value) Bytes() ([]byte, error) {
	buf, err := v.View()
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(buf))
	copy(out, buf)
	return out, nil
}

// View borrows the bytes of an ArrayBuffer or TypedArray without copying. It is valid
// only until this runtime next runs, since any engine call may grow its memory: read
// every other argument first, take the view last, and hand it to something outside this
// runtime before returning. Anything that must outlive that takes Bytes(). An object that
// holds no bytes is resolved by Context.Lent, where that is set.
func (v Value) View() ([]byte, error) {
	addr, size, err := v.window()
	if err == errNotBytes && v.c.Lent != nil && v.IsObject() {
		at := uint32(v.c.rt.call("QJS_GetLent", v.c.handle, v.raw))
		var w [3]uint32
		for i := range w {
			w[i], _ = v.c.rt.mem.ReadUint32Le(at + uint32(i)*4)
		}
		return v.c.Lent(w[0], w[1], w[2])
	}
	if err != nil {
		return nil, err
	}
	if size == 0 {
		return []byte{}, nil
	}
	buf, ok := v.c.rt.mem.Read(addr, size)
	if !ok {
		return nil, errors.New("qjs: byte window outside wasm memory")
	}
	return buf, nil
}

// ── errors ────────────────────────────────────────────────────────────────────

// asError renders a thrown value as a Go error, with its stack if it is an object that
// has one.
func (v Value) asError() error {
	cause := v.String()
	if !v.IsObject() {
		return errors.New(cause)
	}
	stack := v.GetPropertyStr("stack")
	defer stack.Free()
	if stack.IsUndefined() {
		return errors.New(cause)
	}
	return errors.New(cause + "\n" + stack.String())
}

// exception takes the pending exception, clearing it, as a Go error.
func (c *Context) exception() error {
	val := c.callV("JS_GetException", c.handle)
	defer val.Free()
	return val.asError()
}

// throwError throws err into JS as a plain Error, returning the engine's exception value
// for a callback to answer with.
func (c *Context) throwError(err error) uint64 {
	msg := err.Error()
	ptr := c.rt.writeCStr(msg)
	defer c.rt.freeAt(ptr)
	return c.rt.call("QJS_ThrowError", c.handle, ptr, uint64(len(msg)))
}

// ── invoke ────────────────────────────────────────────────────────────────────

// Invoke calls fn with the given this and args, returning its result or a JS error.
func (c *Context) Invoke(fn, this Value, args ...Value) (Value, error) {
	r := c.rt
	var argv uint64
	if len(args) > 0 {
		d := r.invokeDepth
		r.invokeDepth++
		defer func() { r.invokeDepth = d }()
		argv = r.argvAt(d, len(args))
		for i, a := range args {
			r.mem.WriteUint64Le(uint32(argv)+uint32(i*8), a.raw)
		}
	}
	res := c.callV("QJS_Call", c.handle, fn.raw, this.raw, uint64(len(args)), argv)
	return c.normalize(res)
}

// normalize converts a pending exception into a Go error. A returned Error value is data,
// not a failure.
func (c *Context) normalize(v Value) (Value, error) {
	if int32(c.rt.call("JS_HasException", c.handle)) != 0 {
		v.Free()
		return Value{}, c.exception()
	}
	return v, nil
}

// ── eval ──────────────────────────────────────────────────────────────────────

// Eval evaluates src as strict global code and returns its completion value unawaited;
// queued jobs wait for Pump.
func (c *Context) Eval(file, src string) (Value, error) {
	filePtr := c.rt.writeCStr(file)
	defer c.rt.freeAt(filePtr)
	// NUL-terminated for JS_Eval, with the length alongside.
	codePtr := c.rt.writeCStr(src)
	defer c.rt.freeAt(codePtr)
	return c.normalize(c.callV("QJS_Eval", c.handle, codePtr, uint64(len(src)), filePtr))
}

// Pump runs the job queue to completion and reports a job that threw, or, with
// TrackRejections, the rejections left unhandled. It never waits.
func (c *Context) Pump() error {
	n := int32(c.rt.call("QJS_RunJobs", c.handle))
	if n == 0 {
		return nil
	}
	if n < 0 {
		return c.exception()
	}
	reasons := make([]string, n)
	for i := range reasons {
		reason := c.callV("QJS_TakeRejection", c.handle)
		reasons[i] = reason.asError().Error()
		reason.Free()
	}
	return errors.New("unhandled promise rejection: " + strings.Join(reasons, "; "))
}
