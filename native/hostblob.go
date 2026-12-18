// The host blob (§12.9, WASM/host/host-blob.ts): what this loader runs. The loader reads
// only its framing: the version, to choose a blob, and the host script and the engine it
// runs on. Its signatures are checked when it is staged (`--stage-host`), by the host.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strconv"
)

// The envelope's length, as host/bundle.ts lays it out: suite, an Ed25519 and an ML-DSA-65
// key, then a signature by each. The body follows.
const offBody = 1 + 32 + 1952 + 64 + 3309

// hostBody splits the first three parts of env's body: manifest, script and qjs, which
// the host's crypto and transport follow. Each aliases env.
func hostBody(env []byte) (parts [3][]byte, err error) {
	if len(env) < offBody {
		return parts, errors.New("host: truncated envelope")
	}
	body := env[offBody:]
	for i := range parts {
		if len(body) < 4 || uint64(binary.BigEndian.Uint32(body)) > uint64(len(body)-4) {
			return parts, errors.New("host: truncated body")
		}
		n := binary.BigEndian.Uint32(body)
		parts[i], body = body[4:4+n], body[4+n:]
	}
	return parts, nil
}

// hostParts finds the script and the engine in env. Both alias env.
func hostParts(env []byte) (script string, qjsWasm []byte, err error) {
	parts, err := hostBody(env)
	return string(parts[1]), parts[2], err
}

// hostVersion is the version env's manifest declares, compact JSON such as
// `{"version":n,"abi":n}`. A blob that does not read as one is version 0,
// which no host is.
func hostVersion(env []byte) int {
	parts, _ := hostBody(env)
	_, v, _ := bytes.Cut(parts[0], []byte(`"version":`))
	v, _, _ = bytes.Cut(v, []byte(","))
	n, _ := strconv.Atoi(string(bytes.TrimSuffix(v, []byte("}"))))
	return n
}
