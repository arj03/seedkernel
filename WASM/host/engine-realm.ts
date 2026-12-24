// Zero-authority QuickJS realms (§12.3) on any platform's engine table: one qjs.wasm
// instance per realm, driven through its R_* exports (native/qjs/csrc/realm.c) with numbers
// and bytes only. The shared preamble's `__start` reports each invocation's answer through
// the `realm.callDone`/`realm.callFail` imports; a `__host_call` arrives as
// `realm.hostCall`, answered in its frame when the handler already has the answer, and
// otherwise settled later through R_Settle. Invocations are serialized (realm-queue.ts).
//
// What runs on every call (the deadline, the job drain, the host-call ledger) is in
// realm.c, compiled, so this side stays small: on the native target it is interpreted.

import {
  DEFAULT_GUEST_DEADLINE_MS,
  DEFAULT_MAX_OUTSTANDING_HOST_CALL_BYTES,
  DEFAULT_MAX_OUTSTANDING_HOST_CALLS,
  DEFAULT_REALM_MEMORY_BYTES,
} from "./wasm-limits.js";
import { dec, enc, errMessage, type Into, type Lent, type Parts, type Window } from "./util.js";
import { CallBudget, guestPreamble, type Spend } from "./guest-seam.js";
import {
  createDeadlineQueue, monotonicMs, serializeCalls, settleByDeadline,
  HOST_CALL_LATE, REALM_DISPOSED,
  type Answer, type CausalClock, type Invocation, type RealmFactory,
} from "./realm-queue.js";

/** Realm entries running on this host, across every realm: an admission made inside one
 *  waits for a fresh turn (`serializeCalls`). */
let entered = 0;

/** One instance from the platform's engine table. Numbers cross as JS numbers (the table
 *  carries i32 and f64, never i64), bytes through linear memory. A call that traps throws,
 *  and the instance is unusable after it. */
export interface EngineInstance {
  /** An export, resolved once and called with up to twelve numbers. */
  exported(name: string): EngineExport;
  /** Grow linear memory by `pages` of 64 KiB, answering its size before, or -1 when it
   *  cannot grow; 0 pages reads the size. */
  grow(pages: number): number;
  /** An exported global's value, or `null` when there is none by that name. */
  global(name: string): number | null;
  read(ptr: number, len: number): Uint8Array;
  /** Where the platform can lend one: a view of memory without a copy, valid until the
   *  instance next runs. */
  view?(ptr: number, len: number): Uint8Array;
  write(ptr: number, bytes: Window): void;
  /** Where the platform takes one in place of bytes: a window on memory, not read out. */
  lend?(ptr: number, len: number): Lent;
  dispose(): void;
}

export type EngineExport = (...args: number[]) => number;

/** Import handlers by module and name, as WebAssembly's importObject. A handler that throws
 *  traps the export that called it. */
export type EngineImports = Record<string, Record<string, (...args: number[]) => number | void>>;

/** The platform's engine table: instantiate wasm bytes with these imports. */
export type Engine = (wasm: Uint8Array, imports: EngineImports) => EngineInstance | Promise<EngineInstance>;

/** How a `realm.hostCall` answer is packed: `(len << 2) | kind` (realm.c). */
const PARKED = 0, ANSWERED = 1, REFUSED = 3;
/** An R_* entry whose deadline fired (realm.c). */
const INTERRUPTED = -1;
/** From this size, bytes for the guest are written into the buffer it receives them in
 *  (realm.c `R_Arg`): one more call into the realm, one copy fewer. */
const HAND_OVER_BYTES = 16 * 1024;

/** One invocation's execution record. Each host call keeps the record it was made under
 *  and resumes on it, since a deferred invocation outlives its entry (§12.3). */
interface InvocationBudget extends Spend {
  /** Its key in `invocations`; 0 for an entry nobody awaits. */
  id: number;
  budgetMs: number;
  wallDeadline: number;
  /** The clock of the self-initiated work it belongs to, if any. */
  causalClock?: CausalClock;
  /** Who awaits this invocation's answer. */
  answer?: Answer;
  /** The guest answered it itself, rather than its deadline or a failure settling it, or
   *  it is a new turn after such an answer. */
  answered: boolean;
}

/** A realm factory over `engine`, running each realm on `qjs` (qjs.wasm). */
export function engineRealms(engine: Engine, qjs: Uint8Array): RealmFactory {
  return async (opts) => {
    const configuredMs = opts.deadlineMs ?? DEFAULT_GUEST_DEADLINE_MS;
    // The wall-clock deadlines (§12.3), one queue per tier.
    const hostCalls = createDeadlineQueue(), entries = createDeadlineQueue();
    let alive = true;

    // Callers awaiting an invocation's answer (§12.3), by invocation id. Removed on
    // settlement, so a late report finds nothing.
    const invocations = new Map<number, InvocationBudget>();
    let invocationSeq = 0;
    /** Fail an invocation while its answer is pending, answering whether it was. */
    const fail = (invocation: InvocationBudget, err: Error): boolean => {
      if (!invocations.delete(invocation.id)) return false;
      invocation.answer?.reject(err);
      return true;
    };
    // An invocation ends one of two ways: the guest answers it (here, its only path), or
    // the host settles it (`fail`, `discard`). Only the first marks it answered.
    const guestAnswer = (id: number): Answer | undefined => {
      const invocation = invocations.get(id);
      if (!invocation) return undefined;
      invocations.delete(id);
      invocation.answered = true;
      return invocation.answer;
    };

    const failAll = (err: Error): void => {
      for (const invocation of invocations.values()) fail(invocation, err);
    };

    // The invocation whose code holds the thread, or last did.
    let active: InvocationBudget;
    // `deadlineMs` is positive or Infinity: the queue expires an entry before invoking it
    // with what is left, and every other caller passes the realm's validated ceiling.
    const create = (deadlineMs = configuredMs, causalClock?: CausalClock, answered = false): InvocationBudget => ({
      id: 0,
      budgetMs: Math.min(configuredMs, deadlineMs),
      wallDeadline: deadlineMs === Infinity ? Infinity : monotonicMs() + deadlineMs,
      consumedMs: 0,
      causalClock,
      answered,
    });

    // ── the instance ─────────────────────────────────────────────────────────
    let inst!: EngineInstance;
    let R_Buf!: EngineExport, R_Arg!: EngineExport, R_Invoke!: EngineExport, R_Settle!: EngineExport;
    // The exchange buffer's address, and the most this side has grown it to. It moves only
    // when it grows, and realm.c passes the address with every import that grew it.
    let bufPtr = 0;
    let bufLen = -1;
    /** `len` bytes on the realm's heap, which the guest receives next (realm.c `R_Arg`). */
    const answerAt = (len: number): number => {
      const to = R_Arg(len);
      if (to === 0) throw new Error("guest: realm out of memory");
      return to;
    };
    const into: Into = (len, head) => {
      const at = answerAt((head ? head.length : 0) + len);
      if (!head) return inst.lend!(at, len);
      inst.write(at, head);
      return inst.lend!(at + head.length, len);
    };
    /** Stage bytes in the exchange buffer, parts back to back, answering their length.
     *  `toGuest` bytes are the guest's next argument or answer, and large ones are staged
     *  in the buffer it will hold. */
    const stage = (bytes: Parts, toGuest = false): number => {
      // Indexed, not `for...of`: an iterator is an allocation per call on the native loop.
      const one = bytes instanceof Uint8Array;
      let len = 0;
      if (one) len = bytes.length;
      else for (let i = 0; i < bytes.length; i++) len += bytes[i].length;
      let to = bufPtr;
      if (toGuest && len >= HAND_OVER_BYTES) to = answerAt(len);
      else if (len > bufLen) {
        to = R_Buf(len);
        if (to === 0) throw new Error("guest: realm out of memory");
        bufPtr = to;
        bufLen = len;
      }
      if (one) {
        if (len > 0) inst.write(to, bytes);
        return len;
      }
      for (let i = 0, at = to; i < bytes.length; at += bytes[i++].length) {
        if (bytes[i].length > 0) inst.write(at, bytes[i]);
      }
      return len;
    };

    // One entry into the realm under `budget`'s clock. realm.c arms the engine's interrupt
    // for what is left, so an overrun fails the invocation, not the realm.
    const enter = (budget: InvocationBudget, entry: (deadlineNs: number) => number): number => {
      active = budget;
      const start = monotonicMs();
      const left = Math.min(budget.budgetMs - budget.consumedMs, budget.wallDeadline - start);
      let r: number;
      entered++;
      try {
        r = entry(left === Infinity ? 0 : Math.max(1, Math.floor(left * 1e6)));
      } finally {
        entered--;
        const elapsed = monotonicMs() - start;
        budget.consumedMs += elapsed;
        budget.causalClock?.charge(elapsed);
      }
      if (r >= 0) return r;
      if (r === INTERRUPTED) throw new Error(`guest realm: invocation deadline of ${budget.budgetMs}ms exceeded`);
      throw new Error(dec.decode(inst.read(bufPtr, -2 - r)));
    };

    // Settle a parked host.call and run its continuation on the invocation that made the
    // call. In an ownTurns realm, work the guest carries on after answering that invocation
    // (a delivered request's reply, a chain of module calls) is a new turn (§12.3): on the
    // answered invocation's spent clock it would be cut off before it ran. Until the guest
    // answers, the invocation's own deadline bounds it.
    const settle = (callId: number, bytes: Uint8Array | null, error: unknown, made: InvocationBudget): void => {
      if (!alive) return;
      const under = opts.ownTurns && made.answered ? create(configuredMs, made.causalClock, true) : made;
      try {
        let len = 0;
        // An answer the heap has no room for fails the call: left parked, it would hold
        // what waits on it, and the memory that keeps, for good.
        try { if (bytes) len = stage(bytes, true); } catch (err) { bytes = null; error = err; }
        if (!bytes) len = stage(enc.encode(errMessage(error)));
        enter(under, (deadlineNs) => R_Settle(callId, bytes ? 1 : 0, len, deadlineNs));
      } catch (err) {
        // Interrupted or out of memory while resuming: guest code can't catch either, so
        // nothing in the realm will settle what awaited this. The invocation that made the
        // call may be answered already (a prefetch), which leaves the ones still open.
        const failure = err instanceof Error ? err : new Error(String(err));
        if (!fail(under, failure)) failAll(failure);
      }
    };

    const imports: EngineImports = {
      // The Go bridge's import (shim.c); a realm driven through R_* never reaches it.
      env: { callGo: () => { throw new Error("guest realm: env.callGo is not served"); } },
      realm: {
        // The single seam, after realm.c admitted the call. Never throws: a throw would trap
        // the engine mid-frame. A refusal goes back as REFUSED, which the guest sees thrown
        // at its call site.
        hostCall: (callId, remainingMs, buf, nameLen, payloadLen) => {
          try {
            if (buf !== bufPtr) {
              bufPtr = buf;
              bufLen = -1;
            }
            const nameBytes = nameLen < 0 ? -nameLen : nameLen;
            const lent = inst.view?.(buf, nameBytes + payloadLen);
            // A large payload is not read out until its handler is known to need it.
            const large = inst.lend !== undefined && payloadLen >= HAND_OVER_BYTES;
            let bytes = lent ?? inst.read(buf, large ? nameBytes : nameBytes + payloadLen);
            const name = nameLen >= 0
              ? String.fromCharCode.apply(null, bytes.subarray(0, nameLen) as unknown as number[])
              : dec.decode(bytes.subarray(0, nameBytes));
            // A fresh buffer per call is most of what a large argument costs on V8, so a
            // handler that is done with its payload when it returns borrows the realm's.
            if (lent && !opts.hostCall.borrows?.(name)) bytes = lent.slice();
            // The shared record, not a snapshot: concurrent calls charge the same spend.
            const made = active;
            // With no time left in the segment, this refuses.
            const budget = new CallBudget(remainingMs < 0 ? Infinity : remainingMs, made.causalClock, made);
            const lend = large && opts.hostCall.lends?.(name);
            const payload = lend ? inst.lend!(buf + nameBytes, payloadLen)
              : large ? inst.read(buf + nameBytes, payloadLen) : bytes.subarray(nameBytes);
            const result = opts.hostCall(name, payload, budget, lend ? into : undefined);
            if (typeof result === "number") return (result << 2) | ANSWERED;
            if (!(result instanceof Promise)) return (stage(result, true) << 2) | ANSWERED;
            settleByDeadline(hostCalls, budget.remainingMs, result, HOST_CALL_LATE,
              (answer, error) => settle(callId, answer, error, made));
            return PARKED;
          } catch (err) {
            return (stage(enc.encode(errMessage(err))) << 2) | REFUSED;
          }
        },
        // The preamble's two reports. The id is taken first: a guest can call these
        // globals itself, and a made-up id must not buy a host copy.
        callDone: (id, ptr, len) => {
          guestAnswer(id)?.resolve(inst.read(ptr, len));
        },
        callFail: (id, ptr, len) => {
          guestAnswer(id)?.reject(new Error(dec.decode(inst.read(ptr, len))));
        },
      },
    };

    const discard = (reason = REALM_DISPOSED): void => {
      if (!alive) return;
      alive = false;
      failAll(new Error(reason));
      hostCalls.disarmAll();
      entries.disarmAll();
      inst.dispose();
    };
    inst = await engine(qjs, imports);
    // An export that throws trapped, and a trapped engine is unusable: the realm goes with it.
    const guarded = (name: string): EngineExport => {
      const fn = inst.exported(name);
      return (a, b, c, d) => {
        try {
          return fn(a, b, c, d);
        } catch (err) {
          discard(`guest realm failed: ${errMessage(err)}`);
          throw err;
        }
      };
    };
    try {
      R_Buf = guarded("R_Buf");
      R_Arg = guarded("R_Arg");
      R_Invoke = guarded("R_Invoke");
      R_Settle = guarded("R_Settle");
      const R_Eval = guarded("R_Eval");
      if (guarded("R_Init")(opts.memoryLimitBytes ?? DEFAULT_REALM_MEMORY_BYTES,
        DEFAULT_MAX_OUTSTANDING_HOST_CALLS, DEFAULT_MAX_OUTSTANDING_HOST_CALL_BYTES) !== 0) {
        throw new Error("guest: the engine could not create a realm");
      }
      const preamble = stage(enc.encode(guestPreamble()));
      enter(create(Infinity), () => R_Eval(preamble, 1, 0));
      // Top level runs on a fresh budget too, or `for (;;) {}` would wedge the install.
      const len = stage(enc.encode(opts.source));
      enter(create(), (deadlineNs) => R_Eval(len, 0, deadlineNs));
    } catch (err) {
      discard();
      throw err;
    }

    /** One invocation, once the queue has given it the realm. Not `async`, because the
     *  queue needs the `Invocation` when the synchronous part ends, before the answer exists. */
    const invoke = (payload: Parts, deadlineMs: number, causalClock: CausalClock | undefined,
      answer: Answer): Invocation => {
      // Kept through every host-call settlement; a later entry gets its own.
      const budget = create(deadlineMs, causalClock);
      const id = budget.id = ++invocationSeq;
      budget.answer = answer;
      invocations.set(id, budget);
      let deferred = false;
      try {
        const len = stage(payload, true);
        // Runs the entrypoint to its first await and drains the continuations it queued.
        deferred = enter(budget, (deadlineNs) => R_Invoke(id, len, deadlineNs)) === 1;
      } catch (err) {
        // Interrupt or engine fault: nothing inside will report. An answer already
        // reported stands.
        fail(budget, err instanceof Error ? err : new Error(String(err)));
      }
      return { deferred, cancel: (reason) => { fail(budget, reason); } };
    };

    return {
      call: serializeCalls(entries, invoke, () => (alive ? null : new Error(REALM_DISPOSED)),
        configuredMs, opts.ownTurns, () => entered > 0),
      dispose: () => discard(),
    };
  };
}
