package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestMain lets a test run this binary's own main in a child process, the way an operator
// runs it: the child gets its arguments as JSON in the environment.
func TestMain(m *testing.M) {
	// Started from WSL, a Windows binary gets no path in os.Args[0], which tests relaunch it by.
	exe, err := os.Executable()
	if err != nil {
		panic(err)
	}
	os.Args[0] = exe
	if args := os.Getenv("SEEDKERNEL_TEST_LOADER_ARGS"); args != "" {
		var argv []string
		if err := json.Unmarshal([]byte(args), &argv); err != nil {
			panic(err)
		}
		os.Args = append([]string{os.Args[0]}, argv...)
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// hostAuthor is this clone's host author, from the key the genesis blob was signed with
// (WASM/host-author.key), derived as bundle-author.ts hybridAuthorKeysFromSeed derives it.
func hostAuthor(t *testing.T) authorKeys {
	t.Helper()
	seedHex, err := os.ReadFile(filepath.Join("..", "WASM", "host-author.key"))
	if err != nil {
		t.Fatal("host-author.key:", err)
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(seedHex)))
	if err != nil {
		t.Fatal(err)
	}
	edPriv := ed25519.NewKeyFromSeed(seed)
	mlPk, mlSk := testSigner(t).keypair(t, sha256Sum(append(seed, "seedkernel-author-mldsa-v1"...)))
	a := authorKeys{edPriv: edPriv, edPub: edPriv.Public().(ed25519.PublicKey), mlPk: mlPk, mlSk: mlSk}
	if !bytes.Equal(a.edPub, genesisHost[offEdPk:offMlPk]) || !bytes.Equal(a.mlPk, genesisHost[offMlPk:offEdSig]) {
		t.Fatal("host-author.key is not the genesis blob's author: rebuild (cd WASM && npm run build:native)")
	}
	return a
}

// runMainIn runs main in a child in work, over work/data with args and nothing to serve,
// and answers its stderr and whether it exited 0.
func runMainIn(t *testing.T, work string, args ...string) (string, bool) {
	t.Helper()
	err, log := startLoader(t, work, nil, append([]string{"--dir", "data"}, args...)...).exit(t)
	return log, err == nil
}

// The rule main boots by (§12.9), over the blobs beside the data directory. Each blob here
// logs which it is as its script loads; genesis logs nothing.
func TestHostUpdateRule(t *testing.T) {
	bootRealm(t)
	a, script := hostAuthor(t), testScript(t)
	blob := func(v int, first string) []byte { return hostEnvelope(t, a, v, abi, first+"\n"+script) }
	marked := func(v int) []byte { return blob(v, `bridge.log("test host v`+strconv.Itoa(v)+`");`) }
	// Signed once each: an ML-DSA signature differs each time.
	v0, v1 := marked(genesisVersion), marked(genesisVersion+1)
	broken := blob(genesisVersion+2, `throw new Error("broken host");`)
	type files map[string][]byte
	for _, tc := range []struct {
		name    string
		serve   string // the line a start with --listen runs until; "" runs one that does not serve
		before  files
		marked  bool  // whether a marked host booted, rather than genesis
		after   files // nil means absent
		logAlso string
	}{
		{"new that serves becomes good", "kept v", files{"new.skb": v1},
			true, files{"good.skb": v1, "new.skb": nil}, ""},
		{"new that throws is reverted", "serving", files{"good.skb": v1, "new.skb": broken},
			true, files{"good.skb": v1, "new.skb": nil}, "reverted new.skb"},
		// Genesis is the only floor (§12.9): a new.skb below good.skb is the operator's to run.
		{"new below good.skb is tried", "kept v", files{"good.skb": broken, "new.skb": v1},
			true, files{"good.skb": v1, "new.skb": nil}, ""},
		{"new not above genesis is reverted", "serving", files{"new.skb": v0},
			false, files{"new.skb": nil, "good.skb": nil}, "is not above the built-in"},
		// An --op or a --stage-host proves nothing about serving.
		{"a start that does not serve leaves new.skb", "", files{"new.skb": v1},
			false, files{"new.skb": v1, "good.skb": nil}, ""},
		{"newer genesis beats an older good.skb", "", files{"good.skb": v0},
			false, files{"good.skb": v0}, "ignored good.skb"},
	} {
		work := t.TempDir()
		dir := filepath.Join(work, "data.host")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, env := range tc.before {
			if err := os.WriteFile(filepath.Join(dir, name), env, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		log, ok := "", true
		if tc.serve != "" {
			log = startLoader(t, work, nil, "--dir", "data", "--listen", "127.0.0.1:0").until(t, tc.serve)
		} else {
			log, ok = runMainIn(t, work)
		}
		if !ok || strings.Contains(log, "test host v") != tc.marked || !strings.Contains(log, tc.logAlso) {
			t.Fatalf("%s: exited ok=%v, log:\n%s", tc.name, ok, log)
		}
		for name, want := range tc.after {
			got, err := os.ReadFile(filepath.Join(dir, name))
			if want == nil && err == nil || want != nil && !bytes.Equal(got, want) {
				t.Fatalf("%s: %s is not as expected (%v)", tc.name, name, err)
			}
		}
	}
}

// --stage-host keeps a blob as new.skb only once the running host has checked it: one by
// another author, tampered, not above the running version, for another ABI, or an app
// bundle is refused and nothing is kept.
func TestStageHost(t *testing.T) {
	bootRealm(t)
	work, script := t.TempDir(), testScript(t)
	stage := func(env []byte) (string, bool) {
		path := filepath.Join(work, "candidate.skb")
		if err := os.WriteFile(path, env, 0o600); err != nil {
			t.Fatal(err)
		}
		return runMainIn(t, work, "--stage-host", path)
	}
	next := filepath.Join(work, "data.host", "new.skb")
	a := hostAuthor(t)
	env := hostEnvelope(t, a, genesisVersion+1, abi, script)
	tampered := bytes.Clone(env)
	tampered[len(tampered)-1] ^= 1
	for _, tc := range []struct {
		name, why string
		env       []byte
	}{
		{"another author", "not the running host's author", hostEnvelope(t, testAuthor(t), genesisVersion+1, abi, script)},
		{"a tampered blob", "host: signature invalid", tampered},
		{"the running version", "is not above", hostEnvelope(t, a, genesisVersion, abi, script)},
		{"another platform ABI", "platform ABI", hostEnvelope(t, a, genesisVersion+1, abi+1, script)},
		{"an app bundle", "host: signature invalid", signedBundleBytes(t, a, "app", 1, "", nil)},
	} {
		if log, ok := stage(tc.env); ok || !strings.Contains(log, tc.why) {
			t.Fatalf("%s was staged, or refused for another reason:\n%s", tc.name, log)
		}
		if _, err := os.Stat(next); err == nil {
			t.Fatalf("%s: a refused blob was kept", tc.name)
		}
	}
	if log, ok := stage(env); !ok {
		t.Fatalf("the host author's blob was refused:\n%s", log)
	}
	if got, err := os.ReadFile(next); err != nil || !bytes.Equal(got, env) {
		t.Fatalf("new.skb does not hold the staged blob (%v)", err)
	}
}

// loaderRun is one run of the loader on a test's node.
type loaderRun struct {
	cmd            *exec.Cmd
	stdout, stderr *syncBuffer
	done           chan error
}

// startLoader runs main in a child with these arguments and stdin. A child still running
// when the test ends is killed.
func startLoader(t *testing.T, work string, stdin []byte, args ...string) *loaderRun {
	t.Helper()
	argv, _ := json.Marshal(args)
	cmd := exec.Command(os.Args[0])
	cmd.Dir = work
	cmd.Env = append(os.Environ(), "SEEDKERNEL_TEST_LOADER_ARGS="+string(argv))
	cmd.Stdin = bytes.NewReader(stdin)
	r := &loaderRun{cmd: cmd, stdout: &syncBuffer{}, stderr: &syncBuffer{}, done: make(chan error, 1)}
	cmd.Stdout, cmd.Stderr = r.stdout, r.stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill() })
	go func() { r.done <- cmd.Wait() }()
	return r
}

// wait waits for a stderr line matching want, leaving the loader running.
func (r *loaderRun) wait(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(r.stderr.String(), want) {
		if time.Now().After(deadline) {
			r.cmd.Process.Kill()
			t.Fatalf("no %q in:\n%s", want, r.stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// until waits for a stderr line matching want, then stops the loader.
func (r *loaderRun) until(t *testing.T, want string) string {
	t.Helper()
	r.wait(t, want)
	return r.stop()
}

// stop kills the loader, which leaves whatever it had bound behind, and answers its log.
func (r *loaderRun) stop() string {
	r.cmd.Process.Kill()
	<-r.done
	return r.stderr.String()
}

// exit waits for the loader to end by itself.
func (r *loaderRun) exit(t *testing.T) (error, string) {
	t.Helper()
	select {
	case err := <-r.done:
		return err, r.stderr.String()
	case <-time.After(20 * time.Second):
		r.cmd.Process.Kill()
		t.Fatalf("the loader did not exit:\n%s", r.stderr.String())
		return nil, ""
	}
}

// syncBuffer collects a child's stderr while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
