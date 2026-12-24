// `host.call(name, bytes)` (§12.2). One map per realm, built at construction from what
// the bundle declares, so an undeclared service has no handler at all (§12.1). Each host
// service's handlers live with its backend in services/; this file knows none of them.
import { readU32BE, concatBytes, held, Lent, u8, EMPTY, ONE, ZERO, type Bytes, type Into, type Parts, type Window } from "./util.js";
import type { Symmetric } from "./abi.js";
import { isService, type HostTransformName, type ServiceMethod, type ServiceName } from "./domains.js";
import type { ModuleResult } from "./bundle.js";
import { HOST_CALL_SPENT, type CausalClock } from "./realm-queue.js";

/** The libsodium functions and platform primitives the host crypto names use. */
export interface SeamCrypto extends Omit<Symmetric, "sha256"> {
  sha256(msg: Window): Bytes;
  crypto_sign_detached(message: Uint8Array, sk: Uint8Array): Uint8Array;
  crypto_sign_verify_detached(sig: Uint8Array, message: Uint8Array, pk: Uint8Array): boolean;
  randombytes_buf(n: number): Uint8Array;
  crypto_scalarmult(sk: Uint8Array, pk: Uint8Array): Uint8Array;
}

/** Argument bytes in, response bytes out, inline or async. */
export type SeamHandler = ((payload: Uint8Array, budget: CallBudget, into?: Into) => SeamAnswer) & {
  /** It takes a `Lent` payload too (`lendable`). */
  readonly lends?: true;
};
/** Bytes, or how many the handler wrote through `into`. */
type SeamAnswer = Parts | number | Promise<Uint8Array>;

/** A handler that is done with its payload when it returns and reads little of it itself, so
 *  a large one can stay in the realm that sent it, on a platform that lends (util.ts
 *  `Lent`). It copies out what it reads (`held`) and hands the rest to the platform. With a
 *  lent payload comes `into`, for an answer as large, which the platform then writes there. */
export function lendable(fn: (payload: Window, budget: CallBudget, into?: Into) => SeamAnswer): SeamHandler {
  return Object.assign(fn, { lends: true as const });
}

/** One host service's handlers (services/), exactly its `HOST_SERVICES` calls: a missing
 *  or extra method is a compile error. Every name contains a `/`, which module names
 *  cannot (§12.4). */
export type ServiceHandlers<S extends ServiceName> = Record<ServiceMethod<S>, SeamHandler>;

/** The host services this node offers one slot. One left out is not offered. */
export type SeamServices = { [S in ServiceName]?: ServiceHandlers<S> };

/** Cross-realm call by a local service id. `null` when nothing claims it. */
export type LocalCall = (id: string, payload: Uint8Array, deadlineMs?: number,
  causalClock?: CausalClock) => Promise<Uint8Array> | null;

/** This bundle's own WASM modules, by manifest name. Calling one reaches nothing the
 *  guest does not already have. */
export interface SeamModules {
  names: ReadonlySet<string>;
  /** `deadlineMs` is the calling guest's remaining segment, never guest-supplied. */
  call: (name: string, payload: Uint8Array, deadlineMs?: number) => ModuleResult | Promise<ModuleResult>;
}

export interface GuestSeamDeps {
  sodium: SeamCrypto;
  /** Exactly the signed `guest.requires` (§12.2): host services and local service ids. */
  requires: Iterable<string>;
  /** What this node offers. Only declared services are wired; a declared one missing here
   *  fails seam construction, so the bundle fails at install, not on first use. */
  services: SeamServices;
  /** How a declared local service id is answered, resolved at call time. */
  callLocal: LocalCall;
  modules: SeamModules;
}

/** One invocation's accumulated execution time, including host CPU spent on its behalf
 *  (§4.3). */
export interface Spend {
  consumedMs: number;
}

/** The calling guest's execution segment, as the seam sees it. A class because one is
 *  built per host call, on the record layer's hot path. */
export class CallBudget {
  /** @param remainingMs what is left of the segment (`Infinity` when unbudgeted). Zero
   *    is refused here, so no handler needs to check again.
   *  @param causalClock the clock of the self-initiated work this call belongs to, if any.
   *  @param spend the record host CPU time is billed to. */
  constructor(
    readonly remainingMs: number,
    readonly causalClock: CausalClock | undefined,
    private readonly spend: Spend,
  ) {
    if (remainingMs <= 0) throw new Error(HOST_CALL_SPENT);
  }

  /** Bill CPU the host spent for the guest outside its segment (a module call). This
   *  bounds concurrent use, which the wall-clock deadline cannot: N parallel module calls
   *  use N ms per ms waited. */
  charge(ms: number): void {
    if (ms <= 0) return;
    this.spend.consumedMs += ms;
    this.causalClock?.charge(ms);
  }
}

/** The host half of `host.call`. A handler that already has its answer returns the bytes,
 *  and the realm hands them to the guest in the frame that asked: no host promise, no
 *  deadline and no later turn, which is most of what a call costs. One that has to wait
 *  returns a Promise. The guest sees a Promise either way. */
export type HostCall = ((name: string, payload: Window, budget: CallBudget, into?: Into) => SeamAnswer) & {
  /** Whether `name`'s handler is done with its payload when it returns, so the realm may
   *  lend it a view of its memory instead of a copy (engine-realm.ts). Absent: never. */
  borrows?(name: string): boolean;
  /** Whether `name`'s handler takes a `Lent` payload. Absent: none does. */
  lends?(name: string): boolean;
};

export { HOST_TRANSFORM_NAMES } from "./domains.js";

/** The `crypto/` names, derived from `HOST_TRANSFORM_NAMES` so vocabulary and table
 *  cannot drift. */
type CryptoName = `crypto/${HostTransformName}`;

/** The host crypto transforms (§12.1). */
function hostTransforms(sodium: SeamCrypto): Record<CryptoName, SeamHandler> {
  return {
    // [msg] -> 32 bytes.
    "crypto/sha256": lendable((a) => u8(sodium.sha256(a))),
    // [npub 12][key 32][adLen u32][ad][msg] -> msg ‖ tag 16. Views, not copies: the
    // primitives read their arguments before they return, and this is the record layer's
    // hot path.
    "crypto/aes256gcm/seal": lendable((a, _budget, into) => {
      const { npub, key, ad, body } = aeadArgs(a, "seal");
      if (into) {
        sodium.aesGcmSealInto!(key, npub, ad, body, into(body.length + TAG_BYTES));
        return body.length + TAG_BYTES;
      }
      const r = sodium.aesGcmSeal(key, npub, held(ad), held(body));
      return r instanceof Promise ? r.then(u8) : u8(r);
    }),
    // [npub 12][key 32][adLen u32][ad][ct ‖ tag] -> [1][pt] | [0]. A bad tag is an answer;
    // a mis-framed call throws.
    "crypto/aes256gcm/open": lendable((a, _budget, into) => {
      const { npub, key, ad, body } = aeadArgs(a, "open");
      if (into && body.length >= TAG_BYTES) {
        const n = body.length - TAG_BYTES;
        if (sodium.aesGcmOpenInto!(key, npub, ad, body, into(n, ONE))) return 1 + n;
        into(0, ZERO);
        return 1;
      }
      const r = sodium.aesGcmOpen(key, npub, held(ad), held(body));
      if (!(r instanceof Promise)) return r === null ? ZERO : [ONE, u8(r)];
      return r.then((pt) => (pt === null ? ZERO : concatBytes([ONE, u8(pt)])));
    }),
    // [n u32] -> n bytes of host entropy.
    "crypto/random": (a) => {
      const n = readU32BE(a, 0);
      if (n > MAX_RANDOM_BYTES) throw new Error("guest-seam: crypto/random size over cap");
      return sodium.randombytes_buf(n);
    },
    // [sk 32][pk 32] -> [ok u8][shared 32]. ok=0: low-order point.
    "crypto/x25519/dh": (a) => {
      try {
        return [ONE, sodium.crypto_scalarmult(a.subarray(0, 32), a.subarray(32, 64))];
      } catch {
        return ZERO;
      }
    },
  };
}

/** The guest's entrypoints by caller kind (§12.3): the host's own calls, a peer's request
 *  through a `protocols` claim, and another app's call through a `services` claim. */
export const GUEST_ENTRYPOINTS = ["onHost", "onPeer", "onApp"] as const;

/** The envelope kind the host sends only to ask the preamble which entrypoints the guest
 *  defines; it never reaches guest code. Answered `[mask u8]`, bit i set when
 *  `GUEST_ENTRYPOINTS[i]` is a function. */
export const KIND_ENTRYPOINTS = 255;

/** Guest preamble: `host.call`, and the dispatch of each invocation, `[kind u8][caller 32]
 *  [body ...]`, to the guest's entrypoint for that kind of caller: `onHost(body)`,
 *  `onPeer(peer, body)` or `onApp(app, body)`. A kind the guest defines no entrypoint for is
 *  refused, so a guest takes only the callers it wrote code for, and never has to tell them
 *  apart itself. Every realm factory installs `__host_call`, `__callDone` and `__callFail`,
 *  which the preamble moves into its closure, dispatches through `__start`, and settles a
 *  parked call through `__settleHostCall`. */
export function guestPreamble(): string {
  return GUEST_PREAMBLE;
}

const GUEST_PREAMBLE = `
"use strict";
(() => {
// Taken off globalThis, so the guest's own names never collide with the seam's.
const hostCall = __host_call, callDone = __callDone, callFail = __callFail;
delete globalThis.__host_call;
delete globalThis.__callDone;
delete globalThis.__callFail;
let callSeq = 0;
const pending = Object.create(null);
globalThis.__settleHostCall = (callId, ok, v) => {
  const p = pending[callId];
  delete pending[callId];
  if (ok) p.resolve(new Uint8Array(v));
  else p.reject(new Error(v));
};
globalThis.host = {
  // Every name answers a Promise. A refused name throws here, at the call site. bytes is
  // a Uint8Array or ArrayBuffer, or an array of them sent back to back (realm.c).
  call(name, bytes) {
    const callId = ++callSeq;
    // The host answers in this frame when it already has the answer: with the bytes, or
    // with why they could not be handed over, which rejects. Otherwise it parks the call
    // and settles it on a later turn. Called before the table entry exists, so an answer
    // or a synchronous refusal leaves nothing to clean up.
    const now = hostCall(name, callId, bytes);
    if (typeof now === "string") return Promise.reject(new Error(now));
    if (now !== null && now !== undefined) return Promise.resolve(new Uint8Array(now));
    const parked = Promise.withResolvers();
    pending[callId] = parked;
    return parked.promise;
  },
};
// Set by a guest whose answer will arrive in a later invocation of this realm, so the
// queue frees the realm at the end of the synchronous part (realm-queue.ts).
globalThis.__deferred = false;
const fail = (id, e) => callFail(id, String(e && e.message || e));
const ENTRY = ${JSON.stringify(GUEST_ENTRYPOINTS)};
// Run the entrypoint for the caller's kind for one invocation and report its answer as
// bytes, so no guest promise reaches the host. Returns 1 when the invocation deferred.
globalThis.__start = (id, argBuf) => {
  // Cleared here, so a guest cannot leave it set for the next invocation.
  globalThis.__deferred = false;
  try {
    const arg = new Uint8Array(argBuf);
    const kind = arg[0];
    if (kind === ${KIND_ENTRYPOINTS}) {
      let mask = 0;
      for (let i = 0; i < ENTRY.length; i++) if (typeof globalThis[ENTRY[i]] === "function") mask |= 1 << i;
      callDone(id, Uint8Array.of(mask));
      return 0;
    }
    const name = ENTRY[kind];
    const fn = name === undefined ? undefined : globalThis[name];
    if (typeof fn !== "function") {
      throw new Error(name === undefined ? "guest: no caller kind " + kind : "guest: takes no call here: no entrypoint '" + name + "'");
    }
    const body = arg.subarray(33);
    const out = kind === 0 ? fn(body) : fn(arg.subarray(1, 33), body);
    if (out && typeof out.then === "function") {
      out.then((v) => { try { callDone(id, v); } catch (e) { fail(id, e); } },
        (e) => fail(id, e));
    } else {
      callDone(id, out);
    }
  } catch (e) {
    fail(id, e);
  }
  return globalThis.__deferred === true ? 1 : 0;
};
})();
`;

// The realm's memory limit does not cover host allocations, so the seam caps them itself.
const MAX_RANDOM_BYTES = 1 << 20; // 1 MiB per crypto/random call

const TAG_BYTES = 16;
/** The AEAD names' framing, `[npub 12][key 32][adLen u32][ad][body]`. */
function aeadArgs(a: Window, op: string): { npub: Uint8Array; key: Uint8Array; ad: Window; body: Window } {
  if (a.length < 48) throw new Error(`guest-seam: aes256gcm/${op} wants [npub 12][key 32][adLen u32][ad][bytes]`);
  const head = a instanceof Lent ? a.slice(0, 48) : a;
  const adLen = readU32BE(head, 44);
  if (adLen > a.length - 48) throw new Error(`guest-seam: aes256gcm/${op} associated data runs past the call`);
  return {
    npub: head.subarray(0, 12),
    key: head.subarray(12, 44),
    ad: adLen === 0 ? EMPTY : a.subarray(48, 48 + adLen),
    body: a.subarray(48 + adLen),
  };
}

/** The `host.call` a realm runs against. A refusal (unreachable name, spent budget) or a
 *  synchronous handler error throws at the call site; a failed round trip rejects. The
 *  realm handles serialization. */
export function createGuestSeam({ sodium, requires, services, callLocal, modules }: GuestSeamDeps): HostCall {
  // Every reachable name. Install keeps modules, local ids and host names disjoint
  // (bundle.ts), so insertion order does not matter.
  const routes = new Map<string, SeamHandler>();
  const addHost = (handlers: Record<string, SeamHandler>) => {
    for (const [name, fn] of Object.entries(handlers)) routes.set(name, fn);
  };
  addHost(hostTransforms(sodium));
  for (const id of new Set(requires)) {
    // A service comes whole: declaring `identity` wires every `identity/` name.
    if (isService(id)) {
      const handlers = services[id];
      if (handlers === undefined) throw new Error(`guest-seam: the bundle requires "${id}", which this node does not provide`);
      addHost(handlers);
      continue;
    }
    // Any other declared name is another realm's service. One that nothing claims is
    // refused instead of waiting forever.
    routes.set(id, (payload, budget) => {
      const answer = callLocal(id, payload, budget.remainingMs, budget.causalClock);
      if (!answer) throw new Error("guest-seam: no realm claims " + id);
      return answer;
    });
  }
  // This slot's private modules, charged to the caller's segment (§4.3).
  for (const name of modules.names) {
    routes.set(name, (payload, budget) => {
      const r = modules.call(name, payload, budget.remainingMs);
      // A module that ran inside the call answers in it, its time already in the segment.
      if (!(r instanceof Promise) && r.bytes !== null) return r.bytes;
      return Promise.resolve(r).then(({ bytes, ms }) => {
        // The module's own processing time, not wall clock, or queue wait behind one worker
        // would be charged quadratically.
        budget.charge(ms);
        // Null is failure; empty is a module that said nothing (§12.2).
        if (bytes === null) throw new Error("guest-seam: module " + name + " failed");
        return bytes;
      });
    });
  }
  const seam: HostCall = (name, payload, budget, into) => {
    const route = routes.get(name);
    if (!route) throw new Error("guest-seam: no such name " + name + " (not crypto, a module, or declared in guest.requires)");
    // Only a route that takes a window is sent one (`lends`).
    return route(payload as Uint8Array, budget, into);
  };
  seam.lends = (name) => routes.get(name)?.lends === true;
  // The crypto transforms, `identity` and `fs` answer inline and keep nothing of their
  // payload, and a module's is copied to it in the call.
  seam.borrows = (name) => modules.names.has(name) || name.startsWith("crypto/") || name.startsWith("identity/") || name.startsWith("fs/");
  return seam;
}
