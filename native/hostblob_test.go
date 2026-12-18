package main

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The parts of a host blob's body, in order (WASM/host/host-blob.ts).
const (
	partManifest = iota
	partScript
	partQjs
	partSodium
	partMldsa
	partTransport
)

// hostPart is one part of env's body, read independently of readHostBlob.
func hostPart(t testing.TB, env []byte, part int) []byte {
	t.Helper()
	body := env[offBody:]
	for i := 0; ; i++ {
		n := binary.BigEndian.Uint32(body)
		if i == part {
			return body[4 : 4+n]
		}
		body = body[4+n:]
	}
}

// hostEnvelope independently frames and signs a host blob (WASM/host/host-blob.ts) under
// DOMAIN_host as the realm spells it, with the genesis blob's engine, crypto and transport
// and this script, so a disagreement with either reader shows up.
func hostEnvelope(t testing.TB, a authorKeys, version, abi int, script string) []byte {
	t.Helper()
	manifest, err := json.Marshal(map[string]int{"version": version, "abi": abi})
	if err != nil {
		t.Fatal(err)
	}
	var body []byte
	for _, part := range [][]byte{manifest, []byte(script), hostPart(t, genesisHost, partQjs),
		hostPart(t, genesisHost, partSodium), hostPart(t, genesisHost, partMldsa),
		hostPart(t, genesisHost, partTransport)} {
		body = binary.BigEndian.AppendUint32(body, uint32(len(part)))
		body = append(body, part...)
	}
	pre := append(hexBytes(realmString(`toHex(DOMAIN_HOST)`)), manifestSuite())
	pre = append(append(append(pre, a.edPub...), a.mlPk...), sha256Sum(body)...)
	env := append([]byte{manifestSuite()}, a.edPub...)
	env = append(append(env, a.mlPk...), ed25519.Sign(a.edPriv, pre)...)
	return append(append(env, testSigner(t).signDetached(t, pre, a.mlSk)...), body...)
}

// The binary boots the blob it was built with, and finds the parts of a blob framed here
// as the realm frames them.
func TestGenesisHostReads(t *testing.T) {
	bootRealm(t)
	script, engine, err := hostParts(genesisHost)
	if err != nil || script == "" || len(engine) == 0 {
		t.Fatalf("genesis: script %d B, qjs %d B, %v", len(script), len(engine), err)
	}
	if &bootBlob[0] != &genesisHost[0] {
		t.Fatal("the running host is not the genesis blob")
	}
	s, q, err := hostParts(hostEnvelope(t, testAuthor(t), 7, abi, script))
	if err != nil || s != script || !reflect.DeepEqual(q, engine) {
		t.Fatalf("a blob framed here reads back differently: %v", err)
	}
	for _, short := range [][]byte{genesisHost[:offBody-1], genesisHost[:offBody+10]} {
		if _, _, err := hostParts(short); err == nil {
			t.Fatalf("a %d-byte blob was read", len(short))
		}
	}
}

// A host blob is not an app: the two are signed under different prefixes, so the host
// refuses one as the other.
func TestHostBlobIsNotAnApp(t *testing.T) {
	bootRealm(t)
	if _, err := startNode(nodeConfig{KeyHex: testKeyHex(t)}); err != nil {
		t.Fatal("startNode:", err)
	}
	path := filepath.Join(t.TempDir(), "host.skb")
	if err := os.WriteFile(path, genesisHost, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := callRealm("cliLoadBundle", 5*time.Second, qc.NewString(path)); err == nil ||
		!strings.Contains(err.Error(), "bundle: signature invalid") {
		t.Fatalf("a host blob installed as an app: %v", err)
	}
}
