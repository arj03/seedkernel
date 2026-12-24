// The Web globals the shared host code uses that quickjs-ng lacks, each filled only where
// the loader's engine has none: all of them on native, none on Node. Guest realms get only
// ECMAScript intrinsics on every target (§12.3).
//
// Second in the host script, after the UTF-8 codec it fills TextEncoder and TextDecoder
// with, so the globals exist before any module uses one at load time
// (host/domains.ts builds its DOMAIN constants with a `TextEncoder` at module scope).
import { utf8Decode, utf8Encode } from "./utf8.js";

/** The `bridge` members this file uses (abi.ts declares the whole of it). */
declare const bridge: {
  log(line: string): void;
  /** The engine's own UTF-8, on well-formed strings. */
  utf8Encode?(s: string): ArrayBuffer;
  utf8Decode?(bytes: Uint8Array): string;
};

const web = globalThis as { TextEncoder?: unknown; TextDecoder?: unknown; console?: unknown };

// The loader's codec, which is the engine's, or else the guests' own loops.
const encode = bridge.utf8Encode
  ? (s: string) => new Uint8Array(bridge.utf8Encode!((s as string & { toWellFormed(): string }).toWellFormed()))
  : utf8Encode;
const decode = bridge.utf8Decode ?? utf8Decode;
if (web.TextEncoder === undefined) {
  web.TextEncoder = class TextEncoder {
    encode(input: string): Uint8Array { return encode(String(input)); }
  };
}

if (web.TextDecoder === undefined) {
  web.TextDecoder = class TextDecoder {
    decode(buf?: ArrayBuffer | ArrayLike<number>): string {
      return decode(buf instanceof Uint8Array ? buf : new Uint8Array(buf ?? []));
    }
  };
}

// console: quickjs-ng defines none, and shared host code logs through it (for example
// when reporting a wedged transport guest). Everything goes to stderr through
// `bridge.log`, because stdout carries the app's raw response bytes for --op.
if (web.console === undefined) {
  // Message first: quickjs's `stack` holds only the frames, not the message.
  const show = (a: unknown): string => (a instanceof Error && a.stack ? String(a) + "\n" + a.stack : String(a));
  const sink = (...args: unknown[]): void => { bridge.log(args.map(show).join(" ")); };
  web.console = { log: sink, info: sink, debug: sink, warn: sink, error: sink, trace: sink };
}
