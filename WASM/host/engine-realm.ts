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
/** An R_* entry's result (realm.c): it ran past its deadline, or else these bits, the guest
 *  deferred its answer and jobs wait that are not for it. Any lower is another failure. */
const OUT_OF_TIME = -1, FAILED = -2, DEFERRED = 1, OTHERS = 2;
/** From this size, bytes for the guest are written into the buffer it receives them in
 *  (realm.c `R_Arg`): one more call into the realm, one copy fewer. */
const HAND_OVER_BYTES = 16 * 1024;
/** What an invocation gets once its time is up, to let go of what it holds: execution time,
 *  and no host call. */
const GRACE_MS = 20;

/** One invocation's execution record. Until it is over its code runs on it wherever it
 *  resumes, since a deferred invocation outlives its entry (§12.3): a host call keeps the
 *  record it was made under, and what waits on a promise of the guest's own is found by its
 *  id (`run`). */
interface InvocationBudget extends Spend {
  /** Its key in `invocations`; 0 for an entry nobody awaits. */
  id: number;
  budgetMs: number;
  wallDeadline: number;
  /** What is left of its `GRACE_MS`. */
  graceMs: number;
  /** The clock of the self-initiated work it belongs to, if any. */
  causalClock?: CausalClock;
  /** Who awaits this invocation's answer; nobody any more once the caller's time is up. */
  answer?: Answer;
  /** The guest answered it, or it failed or ran out of time; or nobody made it. */
  over: boolean;
}

/** A realm factory over `engine`, running each realm on `qjs` (qjs.wasm). */
export function engineRealms(engine: Engine, qjs: Uint8Array): RealmFactory {
  return async (opts) => {
    const configuredMs = opts.deadlineMs ?? DEFAULT_GUEST_DEADLINE_MS;
    // The wall-clock deadlines (§12.3), one queue per tier.
    const hostCalls = createDeadlineQueue(), entries = createDeadlineQueue();
    let alive = true;

    // Invocations that are not over (§12.3), by id, oldest first. A late report finds nothing.
    const invocations = new Map<number, InvocationBudget>();
    let invocationSeq = 0;
    /** End invocation `id`, answering who awaits it, if anyone still does. */
    const end = (id: number): Answer | undefined => {
      const invocation = invocations.get(id);
      if (!invocation) return undefined;
      invocations.delete(id);
      invocation.over = true;
      return invocation.answer;
    };
    /** End an invocation the guest has not answered, answering whether anyone awaited it. */
    const fail = (invocation: InvocationBudget, err: Error): boolean => {
      const answer = end(invocation.id);
      answer?.reject(err);
      return answer !== undefined;
    };

    const failAll = (err: Error): void => {
      for (const invocation of invocations.values()) fail(invocation, err);
    };

    // The invocation whose code holds the thread, or last did.
    let active: InvocationBudget;
    // `at` is when it ends, Infinity for no end.
    const create = (at = monotonicMs() + configuredMs, causalClock?: CausalClock, over = true): InvocationBudget => ({
      id: 0,
      budgetMs: Math.min(configuredMs, at - monotonicMs()),
      wallDeadline: at,
      consumedMs: 0,
      graceMs: GRACE_MS,
      causalClock,
      over,
    });
    /** Within a millisecond is none, as a host call's deadline fires (`createDeadlineQueue`):
     *  what one that ran out of time resumes has none. */
    const timeLeft = (budget: InvocationBudget, now = monotonicMs()): number => {
      const left = Math.min(budget.budgetMs - budget.consumedMs, budget.wallDeadline - now);
      return left < 1 ? 0 : left;
    };
    /** The clock for work whose own invocation is over (§12.3): `budget`, of the entry that
     *  came to it, or once that has run out the oldest open invocation's with time left, as
     *  what that one waits for may be behind it. With none, the work waits for an entry. */
    const clockFor = (budget: InvocationBudget): InvocationBudget | undefined => {
      if (timeLeft(budget) > 0) return budget;
      for (const open of invocations.values()) {
        if (timeLeft(open) > 0) return open;
      }
      return undefined;
    };

    // ── the instance ─────────────────────────────────────────────────────────
    let inst!: EngineInstance;
    let R_Buf!: EngineExport, R_Arg!: EngineExport, R_Invoke!: EngineExport, R_Settle!: EngineExport;
    let R_Next!: EngineExport, R_Resume!: EngineExport;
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

    // One entry into the realm under `budget`'s clock, answering realm.c's result. realm.c
    // arms the engine's interrupt for what is left, so an overrun fails the invocation, not
    // the realm.
    const enter = (budget: InvocationBudget, entry: (deadlineNs: number) => number): number => {
      active = budget;
      const start = monotonicMs();
      const left = timeLeft(budget, start);
      entered++;
      try {
        // Not 0, which is no deadline; negative is grace (shim.c).
        return entry(left === Infinity ? 0 : Math.floor((left || -budget.graceMs) * 1e6) || -1);
      } finally {
        entered--;
        const elapsed = monotonicMs() - start;
        budget.consumedMs += elapsed;
        if (left === 0) budget.graceMs = Math.max(0, budget.graceMs - elapsed);
        budget.causalClock?.charge(elapsed);
      }
    };
    /** Why the entry that answered `r`, a negative, failed. */
    const failure = (budget: InvocationBudget, r: number): Error => new Error(r === OUT_OF_TIME
      ? `guest realm: invocation deadline of ${budget.budgetMs}ms exceeded`
      : dec.decode(inst.read(bufPtr, -2 - r)));

    /** One entry, answering its result. A negative one has failed what it must: guest code
     *  can catch neither an interrupt nor the engine's out-of-memory error, so nothing in the
     *  realm will settle what awaited the code that died. */
    const attempt = (budget: InvocationBudget, entry: (deadlineNs: number) => number): number => {
      let r = FAILED;
      let err: Error;
      try {
        r = enter(budget, entry);
        if (r >= 0) return r;
        err = failure(budget, r);
      } catch (thrown) {
        err = thrown instanceof Error ? thrown : new Error(String(thrown));
      }
      // The deadline ends the one invocation whose time ran out: another that awaits its
      // work has a deadline too. Out of memory strikes whoever allocates next, so when that
      // one is answered already (a prefetch), it fails the ones still open.
      if (!fail(budget, err) && r !== OUT_OF_TIME) failAll(err);
      return r;
    };

    /** Enter under `budget`, then for whatever jobs that left waiting: a promise one
     *  invocation settles resumes whoever awaits it, on that one's own clock (§12.3), or on
     *  `clockFor`'s once it is over. What ran out of time (realm.c `CUT_OFF`) unwinds in
     *  `budget`'s grace first. Answers the first entry's result. */
    const run = (budget: InvocationBudget, entry: (deadlineNs: number) => number): number => {
      const first = attempt(budget, entry);
      // In an `ownTurns` realm, what invocations leave behind has one new turn between them,
      // so no two can renew each other's.
      let turn: InvocationBudget | undefined;
      let r = first;
      while (alive && (r < 0 || (r & OTHERS) !== 0)) {
        const id = R_Next();
        if (id < 0) break;
        let open = invocations.get(id);
        // Its timer cannot fire in here, and two with nothing left could go on for good.
        if (open && timeLeft(open) === 0 && open.graceMs === 0) {
          fail(open, failure(open, OUT_OF_TIME));
          open = undefined;
        }
        const next = open ?? (opts.ownTurns ? clockFor(turn ??= create(undefined, active.causalClock))
          : id !== 0 && budget.graceMs > 0 ? budget : clockFor(budget));
        if (!next) break;
        r = attempt(next, (deadlineNs) => R_Resume(deadlineNs, open ? 0 : 1));
      }
      return first;
    };

    // Settle a parked host.call and run its continuation on the invocation that made the
    // call, whose own deadline bounds it until that is over. In an ownTurns realm, work the
    // guest carries on after that (a delivered request's reply, a chain of module calls) is a
    // new turn (§12.3).
    const settle = (callId: number, bytes: Uint8Array | null, error: unknown, made: InvocationBudget): void => {
      if (!alive) return;
      const { over } = made;
      const under = opts.ownTurns && over ? create(undefined, made.causalClock) : made;
      run(under, (deadlineNs) => {
        let len = 0;
        // An answer the heap has no room for fails the call: left parked, it would hold
        // what waits on it, and the memory that keeps, for good.
        try { if (bytes) len = stage(bytes, true); } catch (err) { bytes = null; error = err; }
        if (!bytes) len = stage(enc.encode(errMessage(error)));
        return R_Settle(callId, bytes ? 1 : 0, len, deadlineNs, over ? 1 : 0);
      });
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
            // Never past its invocation's end, as the clock may have moved since `remainingMs`.
            settleByDeadline(hostCalls, Math.min(monotonicMs() + budget.remainingMs, made.wallDeadline), result, HOST_CALL_LATE,
              (answer, error) => settle(callId, answer, error, made));
            return PARKED;
          } catch (err) {
            return (stage(enc.encode(errMessage(err))) << 2) | REFUSED;
          }
        },
        // The preamble's two reports. The id is taken first: a guest can call these
        // globals itself, and a made-up id must not buy a host copy.
        callDone: (id, ptr, len) => {
          end(id)?.resolve(inst.read(ptr, len));
        },
        callFail: (id, ptr, len) => {
          end(id)?.reject(new Error(dec.decode(inst.read(ptr, len))));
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
      return (a, b, c, d, e) => {
        try {
          return fn(a, b, c, d, e);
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
      R_Next = guarded("R_Next");
      R_Resume = guarded("R_Resume");
      const R_Eval = guarded("R_Eval");
      if (guarded("R_Init")(opts.memoryLimitBytes ?? DEFAULT_REALM_MEMORY_BYTES, DEFAULT_MAX_OUTSTANDING_HOST_CALLS,
        DEFAULT_MAX_OUTSTANDING_HOST_CALL_BYTES, opts.ownTurns ? 1 : 0) !== 0) {
        throw new Error("guest: the engine could not create a realm");
      }
      // Top level runs on a fresh budget too, or `for (;;) {}` would wedge the install.
      const evaluate = (source: string, preamble: number): void => {
        const len = stage(enc.encode(source));
        const budget = create();
        const r = enter(budget, (deadlineNs) => R_Eval(len, preamble, preamble ? 0 : deadlineNs));
        if (r < 0) throw failure(budget, r);
      };
      evaluate(guestPreamble(), 1);
      evaluate(opts.source, 0);
    } catch (err) {
      discard();
      throw err;
    }

    /** One invocation, once the queue has given it the realm. Not `async`, because the
     *  queue needs the `Invocation` when the synchronous part ends, before the answer exists. */
    const invoke = (payload: Parts, at: number, causalClock: CausalClock | undefined,
      answer: Answer): Invocation => {
      const budget = create(at, causalClock, false);
      // A u32, and neither the first nor the last (realm.c `LEFT`, `CUT_OFF`).
      const id = budget.id = invocationSeq = invocationSeq % 0xfffffffe + 1;
      budget.answer = answer;
      invocations.set(id, budget);
      // Runs the entrypoint to its first await and drains the continuations it queued.
      const r = run(budget, (deadlineNs) => R_Invoke(id, stage(payload, true), deadlineNs));
      return {
        deferred: r > 0 && (r & DEFERRED) !== 0,
        // The caller has been told. Its turn may have time left (`ownTurns`), and keeps it.
        cancel: () => {
          budget.answer = undefined;
          if (budget.wallDeadline === Infinity) return;
          hostCalls.add({ at: budget.wallDeadline, expire: () => { end(id); } });
          // What it waits for ends with it, not a turn of the loop later.
          hostCalls.sweep();
        },
      };
    };

    return {
      call: serializeCalls(entries, invoke, () => (alive ? null : new Error(REALM_DISPOSED)),
        configuredMs, opts.ownTurns, () => entered > 0),
      dispose: () => discard(),
    };
  };
}
