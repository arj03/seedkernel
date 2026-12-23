// The node's signing keypair, derived from its one stored 32-byte master seed (§12.6.2b):
// SHA-256 over `DOMAIN_subkey ‖ label ‖ master`, fed to crypto_sign_seed_keypair.
//
// The derivation keeps the stored secret separate from the signing key, under a versioned
// label, so the peer id can rotate without changing the key file format. One key serves
// every purpose; what a signature means comes from the domain and scope the host picks
// for the calling slot (guest-seam.ts), not from the key. Why not a second keypair:
// docs/ARCHITECTURE.md §12.6.2b.

import { DOMAIN_SUBKEY } from "./domains.js";
import { concatBytes, enc, type Bytes } from "./util.js";

/** Kept narrow so subkey derivation is testable without a whole crypto backend. */
export interface SubkeyCrypto {
  sha256(msg: Uint8Array): Bytes;
  crypto_sign_seed_keypair(seed: Uint8Array): Keypair;
}

/** An Ed25519 keypair. */
export interface Keypair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

/** The keypair `make` derives from `SHA-256(DOMAIN_subkey ‖ label ‖ secret)`. */
function subkey(sodium: Pick<SubkeyCrypto, "sha256">, label: string, secret: Uint8Array,
  make: (seed: Uint8Array) => Keypair): Keypair {
  const seed = new Uint8Array(sodium.sha256(concatBytes([DOMAIN_SUBKEY, enc.encode(label), secret])));
  const kp = make(seed);
  seed.fill(0);
  return kp;
}

/** Deterministic, so a node rebuilds its key at boot from the one secret it stores. The
 *  public half is the peer id and `HOST.identity`; the key signs the link slot's statements
 *  and an app's scoped `identity/sign`. */
export function deriveNodeKey(sodium: SubkeyCrypto, master: Uint8Array): Keypair {
  if (master.length !== 32) throw new Error(`subkey: master seed must be 32 bytes (got ${master.length})`);
  return subkey(sodium, "seedkernel-subkey-channel-v1\0", master, (seed) => sodium.crypto_sign_seed_keypair(seed));
}

/** What deriving the identity's ML-DSA-65 half takes. */
export interface HybridSubkeyCrypto {
  sha256(msg: Uint8Array): Bytes;
  ml_dsa65_keypair_from_seed(seed: Uint8Array): Keypair;
}

/** The ML-DSA-65 half of the node's identity, for `identity/sign-hybrid` (§12.2): derived
 *  from the identity key's own seed (the first 32 bytes of a libsodium Ed25519 secret key)
 *  under its own label, so the node still stores one secret and the PQ key exists only in
 *  the host. Deterministic, so it is the same key on every boot and every target. */
export function deriveHybridKey(sodium: HybridSubkeyCrypto, identity: Keypair): Keypair {
  if (identity.privateKey.length !== 64) {
    throw new Error(`subkey: identity secret key must be 64 bytes (got ${identity.privateKey.length})`);
  }
  return subkey(sodium, "seedkernel-subkey-mldsa-v1\0", identity.privateKey.subarray(0, 32),
    (seed) => sodium.ml_dsa65_keypair_from_seed(seed));
}
