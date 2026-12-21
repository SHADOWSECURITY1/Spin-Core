/**
 * Which algorithms a SPIN deployment accepts, in one place.
 *
 * Every signed or sealed thing SPIN handles names its algorithm (a signature
 * scheme on a device key, a suite on a sealed record, the kind of device key
 * a record key is delivered to). The services check that name against this
 * policy before anything else. So when an algorithm is found weak, retiring
 * it is a configuration change: drop it from the list and it is refused
 * everywhere from the next request, while everything else keeps working.
 *
 * Portable (types and plain data only).
 */
export type SignatureScheme = "ed25519" | "hybrid-ed25519-mldsa65" | "webauthn-es256" | "ecdsa-p256";

/**
 * How a record is encrypted.
 *   aes256gcm-pad256            AES-256-GCM, padded to 256-byte blocks (default)
 *   xchacha20poly1305-pad256    XChaCha20-Poly1305, padded the same way: a
 *                               second, unrelated cipher to move to if AES-GCM
 *                               ever needs replacing
 *   aes256gcm                   AES-256-GCM without padding (records sealed before 0.17)
 */
export type RecordSuite = "aes256gcm-pad256" | "xchacha20poly1305-pad256" | "aes256gcm";

/**
 * How a record key is delivered to a reader's device.
 *   x25519-mlkem768   X25519 and ML-KEM-768 together (default)
 *   x25519            X25519 alone (devices enrolled before 0.19)
 */
export type DeliverySuite = "x25519-mlkem768" | "x25519";

export interface CryptoPolicy {
  /** A name for this policy, recorded with decisions. Change it whenever the lists change. */
  id: string;
  /** Signature schemes accepted from device keys (customers, agents, readers, authorities). */
  signatures: readonly SignatureScheme[];
  /** Record suites whose keys may be released. */
  recordSuites: readonly RecordSuite[];
  /** The suite new records are sealed with. Must be in `recordSuites`. */
  sealWith: RecordSuite;
  /** Kinds of device key a record key may be delivered to. */
  deliverySuites: readonly DeliverySuite[];
}

export const ALL_SIGNATURE_SCHEMES: readonly SignatureScheme[] = ["ed25519", "hybrid-ed25519-mldsa65", "webauthn-es256", "ecdsa-p256"];

export const DEFAULT_CRYPTO_POLICY: CryptoPolicy = Object.freeze<CryptoPolicy>({
  id: "spin-2026-12",
  signatures: ALL_SIGNATURE_SCHEMES,
  recordSuites: ["aes256gcm-pad256", "xchacha20poly1305-pad256", "aes256gcm"],
  sealWith: "aes256gcm-pad256",
  deliverySuites: ["x25519-mlkem768"],
});

export function assertValidPolicy(p: CryptoPolicy): CryptoPolicy {
  if (!p || typeof p.id !== "string" || !p.id) throw new RangeError("crypto policy needs an id");
  if (!Array.isArray(p.signatures) || !Array.isArray(p.recordSuites) || !Array.isArray(p.deliverySuites)) throw new RangeError("crypto policy lists are missing");
  if (!p.recordSuites.includes(p.sealWith)) throw new RangeError("crypto policy seals with a suite it doesn't accept");
  return p;
}

/**
 * A copy of `policy` with algorithms removed, under a new id. If the suite
 * new records are sealed with is retired, name the replacement in `sealWith`.
 */
export function retire(
  policy: CryptoPolicy,
  id: string,
  gone: { signatures?: readonly SignatureScheme[]; recordSuites?: readonly RecordSuite[]; deliverySuites?: readonly DeliverySuite[]; sealWith?: RecordSuite },
): CryptoPolicy {
  return assertValidPolicy({
    id,
    signatures: policy.signatures.filter((s) => !gone.signatures?.includes(s)),
    recordSuites: policy.recordSuites.filter((s) => !gone.recordSuites?.includes(s)),
    sealWith: gone.sealWith ?? policy.sealWith,
    deliverySuites: policy.deliverySuites.filter((s) => !gone.deliverySuites?.includes(s)),
  });
}
