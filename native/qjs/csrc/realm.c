/* A confined guest realm (§12.3) behind a byte-level ABI, for an embedder that drives the
   engine from JavaScript through a generic wasm instance table (host/engine-realm.ts).

   shim.c's QJS_* ABI hands out JSValues as i64 handles, which a JS embedder could only
   carry as BigInts, and costs a call per value built or read. A realm needs far less: its
   embedder moves bytes in and out and never touches a guest value. So every export here
   takes and returns i32 and f64 (ids and durations are f64, a JS number on both sides),
   and bytes move through one exchange buffer in linear memory.

   The mechanics that run on every call live here rather than in the embedder, where they
   would be interpreted JS on the native target: each entry arms the execution deadline,
   runs the guest, drains the jobs it queued and disarms, in one crossing; and the
   host-call ledger (count and byte caps, admission before the payload leaves the guest) is
   kept here. An entry answers -1 when it ran past its deadline (the realm survives it), a
   value at most -2 for a failure whose text is the first (-2 - r) bytes of the exchange
   buffer, or a non-negative result: the DEFERRED and OTHERS bits.

   The exchange buffer moves only when it grows (R_Buf), and every import that hands the
   embedder bytes passes its address, so an embedder can keep the address between calls.
   A failure text that would not fit is cut short.

   One instance is one realm: the runtime, its entry points, the ledger and the exchange
   buffer are statics. The guest preamble (host/guest-seam.ts) calls the three functions
   installed here as __host_call, __callDone and __callFail, which reach the embedder
   through the three `realm` imports. */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <quickjs.h>

/* From shim.c: the runtime constructor, which arms the deadline interrupt handler. */
JSContext *QJS_New(uint64_t memory_limit, int track_rejections);
JSValue QJS_OwnArrayBuffer(JSContext *ctx, uint8_t *buf, size_t len);
void QJS_SetDeadline(int64_t ns_from_now);
int64_t QJS_DeadlineLeft(void);
int QJS_Late(void);
int QJS_TakeLate(void);

/* A guest's host.call. The exchange buffer at `buf` holds the name (|name_len| bytes; a
   negative length marks one that is not ASCII) and then the payload. remaining_ms is what
   is left of the running segment, -1 for an unbounded one. The answer is packed as
   (len << 2) | kind: kind 0 parked (the embedder settles it later through R_Settle), 1
   answered, 3 refused (thrown at the call site). For 1 and 3, the bytes are the first len
   bytes of the exchange buffer. */
__attribute__((import_module("realm"), import_name("hostCall")))
extern int32_t realm_host_call(double call_id, double remaining_ms, uint8_t *buf,
                               int32_t name_len, int32_t payload_len);
/* An invocation's answer bytes, or the message it failed with. */
__attribute__((import_module("realm"), import_name("callDone")))
extern void realm_call_done(double id, const uint8_t *bytes, int32_t len);
__attribute__((import_module("realm"), import_name("callFail")))
extern void realm_call_fail(double id, const char *msg, int32_t len);

enum { ANSWER_PARKED, ANSWER_BYTES, ANSWER_THROW = 3 };

/* An entry's result: the guest deferred its answer; jobs wait that are not for this entry
   (R_Next). */
enum { DEFERRED = 1, OTHERS = 2 };

#define OUT_OF_TIME (-1)
#define FIRST_BUF 4096

static JSContext *ctx;
static JSValue start_fn, settle_fn;

static uint8_t *xbuf;
static size_t xcap;

/* The exchange buffer, grown to hold len bytes plus a NUL; its address. 0 when memory runs
   out, which leaves the old buffer in place. */
uint8_t *R_Buf(int32_t len)
{
    size_t need = (size_t)(len < 0 ? 0 : len) + 1;
    if (need > xcap) {
        size_t cap = xcap ? xcap : FIRST_BUF;
        while (cap < need)
            cap *= 2;
        uint8_t *grown = realloc(xbuf, cap);
        if (!grown)
            return 0;
        xbuf = grown;
        xcap = cap;
    }
    return xbuf;
}

/* Bytes on their way to the guest are staged in the exchange buffer and copied out of it,
   unless the embedder asked for the buffer the guest receives them in (R_Arg) and wrote
   them there: a large payload is then copied once. */
static uint8_t *handed;

/* A buffer of len bytes on the realm's heap, which the next R_Invoke, R_Settle or
   host-call answer hands the guest as its bytes. 0 when the heap cannot hold it. One not
   taken by then is freed. */
uint8_t *R_Arg(int32_t len)
{
    JSRuntime *rt = JS_GetRuntime(ctx);
    js_free_rt(rt, handed);
    handed = js_malloc_rt(rt, len > 0 ? (size_t)len : 1);
    return handed;
}

static void unstage(void)
{
    js_free_rt(JS_GetRuntime(ctx), handed);
    handed = NULL;
}

/* The len bytes the embedder staged, as the guest's ArrayBuffer. */
static JSValue staged(size_t len)
{
    uint8_t *buf = handed;
    handed = NULL;
    if (!buf) {
        buf = js_malloc_rt(JS_GetRuntime(ctx), len ? len : 1);
        if (!buf)
            return JS_ThrowOutOfMemory(ctx);
        memcpy(buf, xbuf, len);
    }
    return QJS_OwnArrayBuffer(ctx, buf, len);
}

/* Appends what fits of s at xbuf + at, answering the new length. */
static size_t append(size_t at, const char *s, size_t len)
{
    if (at + len > xcap)
        len = xcap - at;
    memcpy(xbuf + at, s, len);
    return at + len;
}

/* Takes the pending exception into the exchange buffer as its text, with its stack when it
   has one (the shape qjs/value.go's asError gives native errors). */
static int32_t fail(void)
{
    JSValue exc = JS_GetException(ctx);
    size_t len = 0, slen = 0, n = 0;
    const char *msg = JS_ToCStringLen(ctx, &len, exc);
    const char *stack = NULL;
    if (JS_IsObject(exc)) {
        JSValue s = JS_GetPropertyStr(ctx, exc, "stack");
        if (!JS_IsUndefined(s) && !JS_IsException(s))
            stack = JS_ToCStringLen(ctx, &slen, s);
        JS_FreeValue(ctx, s);
    }
    if (JS_HasException(ctx))
        JS_FreeValue(ctx, JS_GetException(ctx));
    if (!msg) {
        static const char unreadable[] = "guest: exception could not be read";
        n = append(0, unreadable, sizeof unreadable - 1);
    } else {
        n = append(0, msg, len);
        if (stack) {
            n = append(n, "\n", 1);
            n = append(n, stack, slen);
        }
        JS_FreeCString(ctx, msg);
    }
    if (stack)
        JS_FreeCString(ctx, stack);
    JS_FreeValue(ctx, exc);
    return -2 - (int32_t)n;
}

/* ── whose code runs ───────────────────────────────────────────────────────
   Each invocation is a turn, an object that owns the jobs its code waits for (owner.patch):
   a promise one invocation settles resumes another that awaits it, and that code belongs on
   its own clock. So an entry stops at the jobs of another turn, which the embedder enters
   under that one's deadline (R_Next, R_Resume).

   The object holds the invocation's id until that is over: the guest answered it, or the
   embedder failed it and says so. What it leaves behind has no clock of its own. If its
   time was up it is CUT_OFF, and any entry runs it: refused its host calls in one with no
   time left, it lets go of what it holds. Else it is LEFT, a loop that serves every
   invocation, say, and waits for an entry with time left. */
enum { LEFT = 0 };
#define CUT_OFF UINT32_MAX
static JSClassID turn_class;
static int own_turns;

static uint32_t turn_id(JSValueConst turn)
{
    return (uint32_t)(uintptr_t)JS_GetOpaque(turn, turn_class);
}

/* The invocation `turn` belongs to is over. In an own_turns realm its work goes on as a
   turn of its own, so none is cut off. */
static void end_turn(JSValueConst turn, int out_of_time)
{
    if (turn_id(turn) != LEFT)
        JS_SetOpaque(turn, (void *)(uintptr_t)(out_of_time && !own_turns ? CUT_OFF : LEFT));
}

/* Whether a job of `owner` is for the entry of `turn`. */
static int is_for(JSValueConst owner, JSValueConst turn)
{
    uint32_t id = turn_id(owner);
    int own = JS_VALUE_GET_PTR(owner) == JS_VALUE_GET_PTR(turn);
    if (id == CUT_OFF)
        return 1;
    if (id != LEFT)
        return own;
    return (own || !own_turns) && QJS_DeadlineLeft() != 0;
}

/* Runs the queued jobs up to one that is not for this entry, or until the deadline: 0,
   OTHERS, or the failure of the job that threw. Each runs as its own turn's, so what it
   waits for next is that turn's too, and a loop that outlives its invocation never becomes
   part of the one that woke it. */
static int32_t run_jobs(void)
{
    JSRuntime *rt = JS_GetRuntime(ctx);
    JSContext *job_ctx;
    JSValue turn = JS_DupValue(ctx, JS_GetJobOwner(rt));
    int32_t r = 0;
    while (r == 0 && JS_IsJobPending(rt) && !QJS_Late()) {
        JSValueConst owner = JS_GetPendingJobOwner(rt);
        if (!is_for(owner, turn)) {
            r = OTHERS;
            break;
        }
        if (JS_VALUE_GET_PTR(owner) != JS_VALUE_GET_PTR(JS_GetJobOwner(rt)))
            JS_SetJobOwner(rt, JS_DupValue(ctx, owner));
        if (JS_ExecutePendingJob(rt, &job_ctx) < 0)
            r = fail();
    }
    JS_FreeValue(ctx, turn);
    return r;
}

/* Ends an entry: disarms the deadline, and lets having run past it outrank the result. */
static int32_t leave(int32_t r)
{
    QJS_SetDeadline(0);
    if (QJS_TakeLate()) {
        if (JS_HasException(ctx))
            JS_FreeValue(ctx, JS_GetException(ctx));
        return OUT_OF_TIME;
    }
    return r;
}

/* ── the host-call ledger ───────────────────────────────────────────────────
   Every call between its admission and its answer, by guest-minted id, with the bytes it
   holds: its payload, and its answer while that is copied in. Bounded by count and by
   aggregate bytes (host/wasm-limits.ts, passed to R_Init). */
typedef struct {
    double id;
    size_t bytes;
    JSValue turn; /* the one that made it, which its answer resumes */
} Call;

static Call *calls;
static int call_count, max_calls;
static size_t call_bytes, max_bytes;
static char why[96];

static int find_call(double id)
{
    for (int i = 0; i < call_count; i++)
        if (calls[i].id == id)
            return i;
    return -1;
}

/* Charges bytes to the aggregate allowance, or answers why not and charges nothing. */
static const char *charge(size_t bytes)
{
    if (bytes > max_bytes - call_bytes) {
        snprintf(why, sizeof why, "guest: too many outstanding host call payload bytes (cap %zu)", max_bytes);
        return why;
    }
    call_bytes += bytes;
    return NULL;
}

static const char *admit(double id, size_t bytes)
{
    if (call_count >= max_calls) {
        snprintf(why, sizeof why, "guest: too many outstanding host calls (cap %d)", max_calls);
        return why;
    }
    const char *refused = charge(bytes);
    if (refused)
        return refused;
    calls[call_count].id = id;
    calls[call_count].bytes = bytes;
    calls[call_count].turn = JS_DupValue(ctx, JS_GetJobOwner(JS_GetRuntime(ctx)));
    call_count++;
    return NULL;
}

/* Charges an admitted call's answer, or answers why not. */
static const char *reserve(int i, size_t bytes)
{
    const char *refused = charge(bytes);
    if (!refused)
        calls[i].bytes += bytes;
    return refused;
}

static void release(int i)
{
    call_bytes -= calls[i].bytes;
    JS_FreeValue(ctx, calls[i].turn);
    calls[i] = calls[--call_count];
}

static JSValue throw_message(JSContext *c, const char *msg, size_t len)
{
    JSValue err = JS_NewError(c);
    if (JS_IsException(err))
        return err;
    JS_SetPropertyStr(c, err, "message", JS_NewStringLen(c, msg, len));
    return JS_Throw(c, err);
}

/* The bytes of a byte argument, an ArrayBuffer or a Uint8Array's window on one, in place.
   NULL with an exception for anything else, and may be NULL without one for no bytes.
   Runs no guest code. */
static uint8_t *bytes_of(JSContext *c, JSValueConst v, size_t *len)
{
    *len = 0;
    if (JS_IsArrayBuffer(v))
        return JS_GetArrayBuffer(c, len, v);
    return JS_GetUint8Array(c, len, v);
}

/* Bytes the guest hands over: one byte argument, or an array of them that go back to back,
   so a guest never concatenates them. Every part is taken before any window is read:
   taking one can run guest code, which could move the bytes of a window already read. */
typedef struct {
    JSValue one, *parts;
    int64_t n;
} Parts;

static void parts_free(JSContext *c, Parts *p);

/* 0, or -1 with an exception and nothing to free. */
static int parts_take(JSContext *c, JSValueConst v, Parts *p)
{
    p->one = v;
    p->parts = &p->one;
    p->n = 1;
    if (!JS_IsArray(v))
        return 0;
    int64_t n;
    /* js_calloc, whose multiply is checked: a sparse array is as long as the guest says. */
    if (JS_GetLength(c, v, &n) < 0 || !(p->parts = js_calloc(c, (size_t)(n > 0 ? n : 1), sizeof *p->parts)))
        return -1;
    for (p->n = 0; p->n < n; p->n++) {
        p->parts[p->n] = JS_GetPropertyInt64(c, v, p->n);
        if (JS_IsException(p->parts[p->n])) {
            parts_free(c, p);
            return -1;
        }
    }
    return 0;
}

static void parts_free(JSContext *c, Parts *p)
{
    if (p->parts == &p->one)
        return;
    for (int64_t k = 0; k < p->n; k++)
        JS_FreeValue(c, p->parts[k]);
    js_free(c, p->parts);
}

/* Their total length, summed wide and clamped to cap + 1, so the same window passed many
   times cannot wrap it; or -1 with an exception when a part is not bytes. Runs no guest
   code, so the windows stay put until parts_copy. */
static int64_t parts_len(JSContext *c, Parts *p, size_t cap)
{
    uint64_t total = 0;
    size_t len;
    for (int64_t k = 0; k < p->n; k++) {
        if (!bytes_of(c, p->parts[k], &len) && JS_HasException(c))
            return -1;
        total += len;
    }
    return (int64_t)(total > cap ? (uint64_t)cap + 1 : total);
}

static void parts_copy(JSContext *c, Parts *p, uint8_t *to)
{
    size_t len;
    for (int64_t k = 0; k < p->n; k++) {
        uint8_t *b = bytes_of(c, p->parts[k], &len);
        if (len)
            memcpy(to, b, len);
        to += len;
    }
}

static JSValue not_bytes(JSContext *c)
{
    static const char msg[] = "guest: host.call takes Uint8Array | ArrayBuffer, or an array of them";
    if (JS_HasException(c))
        JS_FreeValue(c, JS_GetException(c));
    return throw_message(c, msg, sizeof msg - 1);
}

/* host.call(name, id, bytes). */
static JSValue host_call(JSContext *c, JSValueConst this_val, int argc, JSValueConst *argv)
{
    (void)this_val;
    (void)argc;
    double id;
    size_t name_len;
    if (JS_ToFloat64(c, &id, argv[1]) < 0)
        return JS_EXCEPTION;
    const char *name = JS_ToCStringLen(c, &name_len, argv[0]);
    if (!name)
        return JS_EXCEPTION;
    /* No reachable name is near this long, and the ledger charges the payload alone. */
    if (name_len >= FIRST_BUF) {
        static const char msg[] = "guest: host.call name too long";
        JS_FreeCString(c, name);
        return throw_message(c, msg, sizeof msg - 1);
    }
    Parts p;
    if (parts_take(c, argv[2], &p) < 0) {
        JS_FreeCString(c, name);
        return JS_EXCEPTION;
    }
    JSValue v;
    int64_t total = parts_len(c, &p, max_bytes);
    if (total < 0) {
        v = not_bytes(c);
        goto out;
    }
    size_t payload_len = (size_t)total;
    /* Admitted before the payload leaves the guest heap. */
    const char *refused = admit(id, payload_len);
    if (refused) {
        v = throw_message(c, refused, strlen(refused));
        goto out;
    }
    int i = call_count - 1;
    if (!R_Buf((int32_t)(name_len + payload_len))) {
        release(i);
        v = JS_ThrowOutOfMemory(c);
        goto out;
    }
    int ascii = 1;
    for (size_t k = 0; k < name_len; k++)
        ascii &= (unsigned char)name[k] < 0x80;
    memcpy(xbuf, name, name_len);
    parts_copy(c, &p, xbuf + name_len);
    int64_t left = QJS_DeadlineLeft();
    int32_t r = realm_host_call(id, left < 0 ? -1.0 : (double)left / 1e6, xbuf,
                                ascii ? (int32_t)name_len : -(int32_t)name_len, (int32_t)payload_len);
    size_t answer_len = (size_t)((uint32_t)r >> 2);
    int kind = r & 3;
    if (kind == ANSWER_PARKED) {
        v = JS_NULL;
        goto out;
    }
    /* The import cannot have settled this call, so it is still in the ledger. */
    i = find_call(id);
    if (kind == ANSWER_BYTES) {
        /* Charged while it is copied in; a refused copy rejects with the reason. */
        refused = reserve(i, answer_len);
        v = refused ? JS_NewString(c, refused) : staged(answer_len);
    } else {
        v = throw_message(c, (const char *)xbuf, answer_len);
    }
    unstage();
    release(i);
out:
    parts_free(c, &p);
    JS_FreeCString(c, name);
    return v;
}

/* The guest answers invocation `id`, whose turn this is unless the guest handed its answer
   to another's code (a thenable of its own), which that does not end. */
static void answered(double id)
{
    JSValueConst turn = JS_GetJobOwner(JS_GetRuntime(ctx));
    if ((double)turn_id(turn) == id)
        end_turn(turn, QJS_DeadlineLeft() == 0);
}

/* An invocation's answer, bytes as host.call takes them: one buffer is lent as it is, and
   parts are gathered into a scratch copy, not the exchange buffer, whose address the
   embedder keeps. */
static JSValue call_done(JSContext *c, JSValueConst this_val, int argc, JSValueConst *argv)
{
    (void)this_val;
    (void)argc;
    static const char msg[] = "guest: entrypoint result is not bytes";
    double id;
    size_t len;
    if (JS_ToFloat64(c, &id, argv[0]) < 0)
        return JS_EXCEPTION;
    answered(id);
    Parts p;
    if (parts_take(c, argv[1], &p) < 0)
        return JS_EXCEPTION;
    JSValue v = JS_UNDEFINED;
    int64_t total = parts_len(c, &p, INT32_MAX);
    if (total < 0 || total > INT32_MAX) {
        if (JS_HasException(c))
            JS_FreeValue(c, JS_GetException(c));
        realm_call_fail(id, msg, (int32_t)(sizeof msg - 1));
    } else if (p.n == 1) {
        uint8_t *bytes = bytes_of(c, p.parts[0], &len);
        realm_call_done(id, bytes, (int32_t)len);
    } else {
        uint8_t *out = js_malloc(c, total > 0 ? (size_t)total : 1);
        if (out) {
            parts_copy(c, &p, out);
            realm_call_done(id, out, (int32_t)total);
            js_free(c, out);
        } else {
            v = JS_EXCEPTION;
        }
    }
    parts_free(c, &p);
    return v;
}

static JSValue call_fail(JSContext *c, JSValueConst this_val, int argc, JSValueConst *argv)
{
    (void)this_val;
    (void)argc;
    double id;
    size_t len;
    if (JS_ToFloat64(c, &id, argv[0]) < 0)
        return JS_EXCEPTION;
    answered(id);
    const char *msg = JS_ToCStringLen(c, &len, argv[1]);
    if (!msg)
        return JS_EXCEPTION;
    realm_call_fail(id, msg, (int32_t)len);
    JS_FreeCString(c, msg);
    return JS_UNDEFINED;
}

static void set_global_fn(const char *name, JSCFunction *fn, int length)
{
    JSValue global = JS_GetGlobalObject(ctx);
    JS_SetPropertyStr(ctx, global, name, JS_NewCFunction(ctx, fn, name, length));
    JS_FreeValue(ctx, global);
}

/* Builds the realm: intrinsics, a heap capped at memory_limit bytes, the host-call caps,
   the three seam functions, and the exchange buffer. With turns_own, whatever an invocation
   left behind is a turn of its own (is_for). 0, or -2 when the engine could not start. */
int32_t R_Init(double memory_limit, int32_t outstanding_calls, double outstanding_bytes, int32_t turns_own)
{
    static const JSClassDef turn_def = { "Turn" };
    if (outstanding_calls <= 0 || outstanding_bytes <= 0 || !R_Buf(FIRST_BUF - 1))
        return -2;
    calls = calloc((size_t)outstanding_calls, sizeof *calls);
    if (!calls)
        return -2;
    max_calls = outstanding_calls;
    max_bytes = (size_t)outstanding_bytes;
    ctx = QJS_New((uint64_t)memory_limit, 0);
    if (!ctx)
        return -2;
    own_turns = turns_own;
    JS_NewClassID(JS_GetRuntime(ctx), &turn_class);
    if (JS_NewClass(JS_GetRuntime(ctx), turn_class, &turn_def) < 0)
        return -2;
    /* Every later entry starts at this depth (shim.c, QJS_UpdateStackTop). */
    JS_UpdateStackTop(JS_GetRuntime(ctx));
    start_fn = settle_fn = JS_UNDEFINED;
    set_global_fn("__host_call", host_call, 3);
    set_global_fn("__callDone", call_done, 2);
    set_global_fn("__callFail", call_fail, 2);
    return 0;
}

/* Evaluates the len bytes of the exchange buffer as strict global code under a deadline of
   deadline_ns (0 for none). `preamble` 1 also takes the preamble's entry points, before
   any guest code can replace them with getters. 0 on success. */
int32_t R_Eval(int32_t len, int32_t preamble, double deadline_ns)
{
    xbuf[len] = 0;
    QJS_SetDeadline((int64_t)deadline_ns);
    JSValue v = JS_Eval(ctx, (const char *)xbuf, (size_t)len,
                        preamble ? "guest-preamble.js" : "guest.js",
                        JS_EVAL_TYPE_GLOBAL | JS_EVAL_FLAG_STRICT);
    if (JS_IsException(v))
        return leave(fail());
    JS_FreeValue(ctx, v);
    if (preamble) {
        JSValue global = JS_GetGlobalObject(ctx);
        start_fn = JS_GetPropertyStr(ctx, global, "__start");
        settle_fn = JS_GetPropertyStr(ctx, global, "__settleHostCall");
        JS_FreeValue(ctx, global);
    }
    return leave(0);
}

/* Runs one invocation, __start(id, the len bytes of the exchange buffer), and drains the
   jobs it queued. The id is a u32, and neither LEFT nor CUT_OFF. */
int32_t R_Invoke(double id, int32_t len, double deadline_ns)
{
    JSValue turn = JS_NewObjectClass(ctx, turn_class);
    if (JS_IsException(turn)) {
        unstage();
        return leave(fail());
    }
    JS_SetOpaque(turn, (void *)(uintptr_t)(uint32_t)id);
    JS_SetJobOwner(JS_GetRuntime(ctx), turn);
    JSValue args[2] = { JS_NewFloat64(ctx, id), staged((size_t)len) };
    QJS_SetDeadline((int64_t)deadline_ns);
    JSValue r = JS_Call(ctx, start_fn, JS_UNDEFINED, 2, args);
    JS_FreeValue(ctx, args[1]);
    if (JS_IsException(r))
        return leave(fail());
    int32_t deferred = 0;
    JS_ToInt32(ctx, &deferred, r);
    JS_FreeValue(ctx, r);
    int32_t jobs = run_jobs();
    return leave(jobs < 0 ? jobs : jobs | (deferred == 1 ? DEFERRED : 0));
}

/* The invocation the next job belongs to, or LEFT or CUT_OFF for one that is over, or -1
   with no job waiting. */
double R_Next(void)
{
    JSRuntime *rt = JS_GetRuntime(ctx);
    return JS_IsJobPending(rt) ? turn_id(JS_GetPendingJobOwner(rt)) : -1;
}

/* Runs the jobs from the next one on, as an entry of its turn. `over` tells that the
   embedder failed that turn's invocation, or that its time ran out. */
int32_t R_Resume(double deadline_ns, int32_t over)
{
    JSRuntime *rt = JS_GetRuntime(ctx);
    JS_SetJobOwner(rt, JS_DupValue(ctx, JS_GetPendingJobOwner(rt)));
    if (over)
        end_turn(JS_GetJobOwner(rt), 1);
    QJS_SetDeadline((int64_t)deadline_ns);
    return leave(run_jobs());
}

/* Settles a parked host.call, resolving it with the len bytes of the exchange buffer when
   ok is 1 or rejecting it with them as the message, and drains the continuation, on the turn
   that made the call, `over` as in R_Resume. An answer the ledger cannot hold rejects with
   the reason instead. 0 for a call no longer parked, which there is nothing to settle. */
int32_t R_Settle(double call_id, int32_t ok, int32_t len, double deadline_ns, int32_t over)
{
    int i = find_call(call_id);
    if (i < 0) {
        unstage();
        return 0;
    }
    JSValue arg;
    const char *refused = ok ? reserve(i, (size_t)len) : NULL;
    if (refused) {
        ok = 0;
        arg = JS_NewString(ctx, refused);
    } else {
        arg = ok ? staged((size_t)len) : JS_NewStringLen(ctx, (const char *)xbuf, (size_t)len);
    }
    unstage();
    if (over)
        end_turn(calls[i].turn, 1);
    JS_SetJobOwner(JS_GetRuntime(ctx), JS_DupValue(ctx, calls[i].turn));
    release(i);
    JSValue args[3] = { JS_NewFloat64(ctx, call_id), JS_NewBool(ctx, ok), arg };
    QJS_SetDeadline((int64_t)deadline_ns);
    JSValue r = JS_Call(ctx, settle_fn, JS_UNDEFINED, 3, args);
    JS_FreeValue(ctx, arg);
    if (JS_IsException(r))
        return leave(fail());
    JS_FreeValue(ctx, r);
    return leave(run_jobs());
}
