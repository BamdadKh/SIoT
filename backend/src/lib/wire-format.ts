/**
 * Fixed byte lengths shared by every route that puts these values on the wire.
 *
 * These are not preferences, they are a contract with `frontend/lib/crypto/`.
 * Changing one without changing the client rejects every request with a 400
 * before a handler sees it — which is the intended failure, but only if there is
 * one definition to change. Two copies drifting apart is how a size check ends
 * up validating nothing.
 */

/** `SALT_BYTES` in `frontend/lib/crypto/random.js` — 128-bit Argon2id salt. */
export const SALT_BYTES = 16;

/** HKDF-SHA256 output, `info = "siot/auth/v1"`. */
export const LOGIN_KEY_BYTES = 32;

/** iv(12) || ciphertext(32) || tag(16), per `frontend/lib/crypto/vault-key.js`. */
export const WRAPPED_VAULT_KEY_BYTES = 60;

/**
 * The vault document blob, `iv(12) || ciphertext || tag(16)`, per
 * `frontend/lib/crypto/vault.js`. Unlike everything above it this one is
 * variable-length — it holds the whole vault, which grows with the device list —
 * so the check is a range rather than an equality.
 *
 * The floor is the AEAD overhead plus one byte, which is the shortest thing that
 * could be a real blob rather than a malformed one. The ceiling is a guess with
 * a purpose: it is not a security boundary, it is a limit on how much storage
 * one account can consume in a single write. 256 KiB is roughly a thousand
 * device entries, comfortably beyond a real vault and comfortably inside the
 * 1 MiB body limit even after base64's 4/3 expansion.
 */
export const VAULT_BLOB_MIN_BYTES = 12 + 16 + 1;
export const VAULT_BLOB_MAX_BYTES = 256 * 1024;

/** 128-bit random, generated in the browser at provisioning time (design 5.1). */
export const DEVICE_ID_BYTES = 16;

/** Ed25519 public key, `frontend/lib/crypto/` device key derivation (design 5.1). */
export const SIGN_PUB_BYTES = 32;

/** `0x00000000 || seq(8B BE)`, design Section 7.2. */
export const NONCE_BYTES = 12;

/** Ed25519 signature over `AAD || nonce || ciphertext`, design Section 7.3. */
export const SIG_BYTES = 64;

/**
 * `AES-256-GCM(device_data_key, nonce, CBOR{t, r}, AAD)`, design Section 7.3.
 * Floor is the GCM tag plus one byte of CBOR, same reasoning as the vault blob
 * floor. No ceiling from the protocol itself; `RECORD_CIPHERTEXT_MAX_BYTES` is a
 * generous storage cap (one reading upload, not a batch), comfortably inside the
 * body limit after base64 expansion.
 */
export const RECORD_CIPHERTEXT_MIN_BYTES = 16 + 1;
export const RECORD_CIPHERTEXT_MAX_BYTES = 4 * 1024;

/**
 * The AAD's `version` and `record_type` bytes (design Section 7.3) are fixed
 * protocol constants for v1, not wire fields — `POST /records` carries only
 * `{ device_id, seq, nonce, ciphertext, sig }` (design 7.3's own example), so
 * both sides reconstruct the same AAD from these plus the wire `device_id` and
 * `seq`. `record_type` is reserved for Phase 7's per-schema record types; until
 * then every record is type 0.
 */
export const PROTOCOL_VERSION = 1;
export const RECORD_TYPE_V1 = 0;

/** `seq` is a uint64; 20 digits covers up to 2^64-1 with room to spare. */
export const SEQ_MAX_DIGITS = 20;
export const UINT64_MAX = (1n << 64n) - 1n;

/**
 * `iv(12) || AES-256-GCM(device_B_data_key)(32) || tag(16)`, design Section 9 —
 * the same shape as `WRAPPED_VAULT_KEY_BYTES` because both wrap a 32-byte key,
 * kept as its own constant since the two are unrelated wire values that would
 * otherwise look coupled by accident.
 */
export const GRANT_BLOB_BYTES = 60;

/**
 * `device_commands.id`, the delivery cursor named in roadmap 11.2/11.4
 * (design Section 11, not yet written). A bigserial is a signed 64-bit
 * integer, narrower than `SEQ_MAX_DIGITS`/`UINT64_MAX` above — kept as its
 * own bound rather than reusing those, since a delivery cursor and a
 * device's own `seq` are unrelated concepts that happen to share a
 * decimal-string wire shape.
 */
export const CURSOR_MAX_DIGITS = 19;
export const CURSOR_MAX = (1n << 63n) - 1n;

/**
 * `AES-256-GCM(device_command_key, random nonce, {command_seq, type, args}, AAD)`,
 * design Section 11.0/11.2. Same floor reasoning as `RECORD_CIPHERTEXT_MIN_BYTES`;
 * the ceiling is smaller than a record's, since a command's `{type, args}`
 * (roadmap 11.5) is meant to stay small by construction and this is a
 * generous cap on top of that rather than the real bound.
 */
export const COMMAND_CIPHERTEXT_MIN_BYTES = 16 + 1;
export const COMMAND_CIPHERTEXT_MAX_BYTES = 1024;

/**
 * A random 96-bit nonce — design Section 11.0's deliberate reversal of the
 * record nonce rule (the browser is the encrypting party here and has a real
 * CSPRNG, unlike a device at boot). Same size as `NONCE_BYTES` but kept as
 * its own constant: one is derived from `seq`, this one is CSPRNG, and the
 * two must not look coupled by accident.
 */
export const COMMAND_NONCE_BYTES = 12;

/**
 * The granted-read challenge, design Section 9.4:
 * `expiry(8B) || random(16B) || HMAC-SHA256(32B)`. Opaque to the device, which
 * signs it and sends it back. The TTL only has to cover one round trip on a
 * slow link.
 */
export const CHALLENGE_BYTES = 56;
export const CHALLENGE_TTL_SECONDS = 60;

/** Domain separation for the granted-read signature. */
export const GRANTED_READ_LABEL = 'siot/granted-read/v1';
