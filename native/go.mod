module seedkernel

go 1.27.5

require github.com/tetratelabs/wazero v1.12.0

require golang.org/x/sys v0.46.0

// The wazero fork carrying the inline termination check for the §4.3 module-call bound. It
// tests the module's Closed word inline on every back-edge and on entry to every function
// that makes calls, and exits to Go only when it is set. An armed runtime enters compiled
// code as a syscall (wazero#2533, open), without which a spinning module deadlocks a
// stop-the-world. It makes the bound cost percent rather than multiples, see
// module_bound_bench_test.go.
//
// Fetched from the fork rather than a working copy: a bound only this machine can build is
// a bound nobody has. A path replace made that impossible to check out and
// verify. Pinned to a commit rather than a branch so a fork push cannot change what this
// builds; drop the replace entirely if the change lands upstream.
//
// Two build tags in the fork drop code the loader never runs: wazero_nointerp the interpreter
// (the loader configures only the compiler) and wazero_nodwarf debug/dwarf (source lines in
// wasm stack traces). The release build passes both, README.md §10.2.
//
// It also lowers a vector shift by a constant to one immediate shift, and a one-source
// i8x16.shuffle to one PSHUFB, on amd64: seedstore's SIMD codec runs ~5% faster.
// And it makes the binary ~6% smaller: three small helpers of its compiler stay out of line, and
// reflection, the disk cache and a debug printer are linked only into a program that uses them.
//
// It carries three more open wazero PRs: #2577, without which a module looping on ref.func grows the
// host's heap outside its memory cap, #2622 for wrong comparisons with zero, and #2529 for merged
// compares and branches. With that last one, register eviction by use count and 32-bit additions
// as LEA, a round trip takes 5-7% less time on amd64.
replace github.com/tetratelabs/wazero => github.com/arj03/wazero v0.0.0-20270101192637-2887a0d01e7d
