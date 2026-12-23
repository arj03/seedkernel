// The Node platform (§12.9): the platform ABI (abi.ts) over Node's own modules, and the
// Web APIs it shares with the browser's (platform-web.ts). The Node loader runs a host
// blob's script on it (loader-node.ts), and the Node library runs the same host in-process
// (shell-node.ts).

import { once } from "node:events";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { createServer, connect as tcpConnect, type Server, type Socket } from "node:net";
import { nodeRawFiles } from "../services/fs-node.js";
import { nodeRawDatagrams } from "../services/datagrams-node.js";
import { EMPTY, errMessage } from "./util.js";
import { webBridge } from "./platform-web.js";
import { nodeSymmetric, packageHostBlob } from "./crypto-node.js";
import type { Platform } from "./platform.js";
import { PLATFORM_ABI, type NetDispatchers, type PlatformBridge, type PlatformNet } from "./abi.js";

/** Windows' libuv has no Unix sockets, only named pipes, which live outside the file
 *  system: there a local socket's path is a file naming a random pipe, private to this user
 *  as the directory it sits in is. */
const PIPES = process.platform === "win32";
const PIPE_NAME = /^\\\\\.\\pipe\\seedkernel-[0-9a-f]{32}$/;
/** The pipe a path names, or null when there is none. Anything else there is most likely a
 *  native node's Unix socket, which this platform cannot reach, so it must never read as
 *  nobody serving: that throws. */
function localAddress(path: string): string | null {
  if (!PIPES) return path;
  let name = "";
  try { name = readFileSync(path, "utf8").trim(); } catch (e) {
    // Only a missing path is nothing: a Unix socket refuses stat and reads (EACCES).
    if ((e as NodeJS.ErrnoException)?.code === "ENOENT") return null;
  }
  if (!PIPE_NAME.test(name)) throw new Error(`${path}: a native node's control socket, which only the native binary reaches on Windows`);
  return name;
}
/** Whether something answers at a local address, so a live socket is never replaced. */
async function answers(addr: string): Promise<boolean> {
  const s = tcpConnect({ path: addr });
  try { await once(s, "connect"); return true; } catch { return false; } finally { s.destroy(); }
}

/** A Node platform over the package's own host blob. `argv` is the operator's command line,
 *  which a library node has none of. */
export function nodePlatform(argv: string[] = []): Required<Platform> {
  // ── process, modules, engine ───────────────────────────────────────────────
  const bridge: PlatformBridge = {
    abi: PLATFORM_ABI,
    banner: "seedkernel-shell",
    argv: () => argv.join("\0"),
    log: (line) => { console.error(line); },
    stdout: (bytes) => { process.stdout.write(bytes); },
    // Whatever was piped in, or empty. Reading fd 0 throws instead of blocking when stdin
    // is an unredirected terminal, which also means no argument.
    stdin: () => {
      try { return new Uint8Array(readFileSync(0)); } catch { return EMPTY; }
    },
    ...webBridge(),
    // OpenSSL, synchronously, rather than WebCrypto's promise per record.
    ...nodeSymmetric,
    hostBlob: packageHostBlob,
  };

  // ── sockets ────────────────────────────────────────────────────────────────
  const sockets = new Map<number, Socket>();
  const servers: Server[] = [];
  let socketSeq = 0, localSeq = 0, graceMs = 0;
  let events!: NetDispatchers;

  /** One socket under the ABI's rules: the first read may start at once and each later one
   *  waits for `resume`, and a close is reported unless the host made it hard. */
  function adopt(socket: Socket): number {
    const id = ++socketSeq;
    sockets.set(id, socket);
    socket.on("data", (chunk: Buffer) => {
      socket.pause();
      events.deliver(id, new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
    });
    // A hard local close dropped the entry first, so it is not reported.
    const gone = () => { if (sockets.delete(id)) events.closed(id); };
    socket.on("close", gone);
    socket.on("error", gone);
    return id;
  }

  /** Keep a server that is binding: a failure to bind throws, and a failed accept later
   *  (EMFILE and the like) loses that connection, not the listener. */
  async function serve(server: Server, name: string): Promise<void> {
    await once(server, "listening");
    server.on("error", (err) => { console.error(`[net] accept on ${name}: ${errMessage(err)}`); });
    servers.push(server);
  }

  const net: PlatformNet = {
    install(closeGraceMs, dispatchers) {
      graceMs = closeGraceMs;
      events = dispatchers;
    },
    connect: (host, port) => adopt(tcpConnect(port, host)),
    async listen(hostname, port) {
      // The IP alone: the transport's half-open budget groups by source IP.
      const server = createServer((socket) => { events.accept(bound(), adopt(socket), socket.remoteAddress ?? ""); });
      const bound = () => (server.address() as { port: number }).port;
      server.listen(port, hostname);
      await serve(server, `${hostname}:${port}`);
      return bound();
    },
    async listenLocal(path) {
      const live = localAddress(path);
      if (live !== null && await answers(live)) throw new Error(`${path}: a node already listens there`);
      const addr = PIPES ? `\\\\.\\pipe\\seedkernel-${randomBytes(16).toString("hex")}` : path;
      if (!PIPES) rmSync(path, { force: true });
      const key = -++localSeq;
      const server = createServer((socket) => { events.accept(key, adopt(socket), "local"); });
      // Owner-only from the moment it is bound: a chmod after would leave a window, and a
      // connection accepted in it would stay.
      const umask = PIPES ? null : process.umask(0o177);
      try { server.listen(addr); } finally { if (umask !== null) process.umask(umask); }
      await serve(server, path);
      if (PIPES) writeFileSync(path, addr, { mode: 0o600 });
      return key;
    },
    // A path naming no pipe still answers an id, whose socket fails and reports closed.
    connectLocal: (path) => adopt(tcpConnect({ path: localAddress(path) ?? "\\\\.\\pipe\\seedkernel-none" })),
    send: (id, bytes) => { sockets.get(id)?.write(bytes); },
    buffered: (id) => sockets.get(id)?.writableLength ?? 0,
    resume: (id) => { sockets.get(id)?.resume(); },
    close(id, graceful) {
      const socket = sockets.get(id);
      if (!socket) return;
      if (!graceful) {
        sockets.delete(id);
        socket.destroy();
        return;
      }
      // end() flushes what is queued and sends FIN; the grace covers a peer that never
      // closes its side. Until it is gone the socket is reported open, so the driver
      // counts it (services/link.ts). A paused socket never reads that FIN, so it reads on,
      // dropping what comes.
      socket.removeAllListeners("data");
      socket.end();
      socket.resume();
      setTimeout(() => socket.destroy(), graceMs).unref();
    },
    closeListeners() {
      for (const server of servers.splice(0)) server.close();
    },
  };

  return { bridge, fs: nodeRawFiles, net, udp: nodeRawDatagrams() };
}
