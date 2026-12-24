// The control endpoint (§12.8): a serving node takes `--op` calls from its local operator,
// so a tool reaches the running node's app instead of booting a second node over its
// directory. It is a local socket beside the data directory, owner-only, and nothing
// listens on the network: being this user is the authority it asks for.
//
//   node      [0] on connect, before the caller sends anything
//   request   [len u32][appLen u8][app][op frame]   (len counts from appLen)
//   answer    [status u8][len u32][bytes]   status 0: the app's answer; 1: an error, as text
//
// One request per connection.
import { concatBytes, errMessage, enc, dec, readU32BE, u8, Fifo } from "./util.js";
import { OpArgs } from "./op-frame.js";
import type { LocalChannels, RawLink } from "../services/socket-seam.js";
import type { AppHandle } from "./shell-core.js";

/** The largest request: a whole-file op argument, held whole in memory (briefly twice, as
 *  it is copied into the realm). */
export const CONTROL_MAX_BYTES = 1 << 30;
const STATUS_OK = 0, STATUS_ERROR = 1;

/** Beside the data directory, as the freshness store is. */
export function controlPathFor(dir: string): string {
  return dir.replace(/[/\\]+$/, "") + ".control";
}

/** Bytes from a stream link, read as they are needed. */
function reader(link: RawLink) {
  // A queue, since a whole-file request is thousands of reads; `taken` bytes of the front
  // one are already out.
  const chunks = new Fifo<Uint8Array>();
  let have = 0, want = 0, taken = 0, closed = false;
  let wake: (() => void) | null = null;
  link.onData((b) => {
    chunks.push(u8(b));
    have += b.length;
    if (have >= want) wake?.();
    link.resume?.();
  });
  link.onClose(() => { closed = true; wake?.(); });
  return {
    /** The next n bytes, or null if the link closed first. */
    async take(n: number): Promise<Uint8Array | null> {
      const parts = await this.parts(n);
      return parts && (parts.length === 1 ? parts[0] : concatBytes(parts));
    },
    /** The same, as the pieces they arrived in. */
    async parts(n: number): Promise<Uint8Array[] | null> {
      while (have < n && !closed) {
        want = n;
        await new Promise<void>((r) => { wake = r; });
        wake = null;
      }
      if (have < n) return null;
      const out: Uint8Array[] = [];
      for (let at = 0; at < n;) {
        const c = chunks.at(0), k = Math.min(c.length - taken, n - at);
        out.push(c.subarray(taken, taken + k));
        at += k;
        taken += k;
        if (taken === c.length) {
          chunks.shift();
          taken = 0;
        }
      }
      have -= n;
      return out;
    },
  };
}

export interface ControlOptions {
  dir: string;
  local: LocalChannels;
  /** The app a request names, or the node's only app when it names none. */
  app(name: string): AppHandle | undefined;
}

/** Listen for control requests beside `dir`. Answers the socket's path. */
export async function serveControl(o: ControlOptions): Promise<string> {
  const path = controlPathFor(o.dir);
  await o.local.listenLocal(path, (link) => { void answer(link).catch(() => link.close(false)); });
  return path;

  async function answer(link: RawLink): Promise<void> {
    const r = reader(link);
    link.send(Uint8Array.of(0));
    const head = await r.take(4);
    const len = head ? readU32BE(head, 0) : 0;
    if (len < 1 || len > CONTROL_MAX_BYTES) return link.close(false);
    const nameLen = await r.take(1);
    if (!nameLen || 1 + nameLen[0] > len) return link.close(false);
    const appName = await r.take(nameLen[0]), arg = appName && await r.parts(len - 1 - nameLen[0]);
    if (!arg) return link.close(false);
    const name = dec.decode(appName!);
    let out: OpArgs;
    try {
      const app = o.app(name);
      if (!app) throw new Error(name ? `no app ${name} on this node` : "name the app: this node has none or several");
      out = new OpArgs().u8(STATUS_OK).blob(await app.invoke(arg));
    } catch (e) {
      out = new OpArgs().u8(STATUS_ERROR).text(errMessage(e));
    }
    for (const part of out.split()) link.send(part);
    link.close(true);
  }
}

/** A link to the node serving `dir` once that node has spoken, or null when none does.
 *  Nothing goes out before: a socket nobody serves never speaks. */
async function reach(o: Pick<ControlOptions, "dir" | "local">) {
  const link = o.local.connectLocal(controlPathFor(o.dir));
  const r = reader(link);
  const hello = await r.take(1);
  if (hello && hello[0] === 0) return { link, r };
  link.close(false);
  return null;
}

/** Whether a node serves `dir`, asked without sending it anything. */
export async function controlServes(o: Pick<ControlOptions, "dir" | "local">): Promise<boolean> {
  const node = await reach(o);
  node?.link.close(false);
  return node !== null;
}

/** One op to the node serving `dir`: its answer, or null when no node serves there.
 *  Throws when the app failed the call or the node dropped it. */
export async function controlInvoke(
  o: Pick<ControlOptions, "dir" | "local">, app: string, opFrame: Uint8Array,
): Promise<Uint8Array | null> {
  const name = enc.encode(app);
  if (name.length > 255) throw new Error("control: app name too long");
  if (1 + name.length + opFrame.length > CONTROL_MAX_BYTES) throw new Error("control: argument too large");
  const node = await reach(o);
  if (!node) return null;
  const { link, r } = node;
  link.send(new OpArgs().u32(1 + name.length + opFrame.length).u8(name.length).bytes(name).build());
  link.send(opFrame);
  const status = await r.take(5);
  const body = status && await r.take(readU32BE(status, 1));
  link.close(false);
  if (!status || !body) throw new Error("control: the node closed the call before answering");
  if (status[0] !== STATUS_OK) throw new Error(dec.decode(body));
  return body;
}
