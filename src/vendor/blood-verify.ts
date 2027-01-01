/**
 * @bloodclient/verify — Zero-dependency Browser & Node 22+/24+ Cryptographic Verifier SDK.
 *
 * Uses strictly standard WebCrypto (`crypto.subtle` SHA-256 + Ed25519) and a pure
 * Base58/Hex/Base64 codec, and for the compressed accounts of Light its own Poseidon and
 * Keccak-256, which WebCrypto does not have. Zero npm dependencies.
 *
 * Cryptographic honesty & fail-closed security model:
 * - Tier 1 (`L1_CRYPTOGRAPHIC_PROOF`): Block & transaction proofs anchored to leader-signed
 *   FEC roots, 20-byte-truncated SHA-256 `block_id` Merkle trees (`node/shred.blood`), AND
 *   mandatory authenticated raw Solana Merkle data shreds. The slot and the blockhash are read
 *   out of the last FEC set of the block, a transaction out of its entries, which are followed
 *   from the start of their batch up to it — nothing is taken on faith from JSON.
 *   Proven is that a transaction is IN THE BLOCK that this leader has sealed for this slot. Not
 *   proven is that it succeeded (failed transactions are in blocks too), nor that the cluster
 *   has kept the block.
 * - Tier 1 (`L1_POSEIDON_MERKLE_PROOF`): Compressed accounts of Light. The leaf is computed from
 *   what the account holds, and from the leaf the root of its state tree (Poseidon over BN254).
 *   Whose root that is, only the account of the tree says: read it from another node
 *   (`readStateTreeRoots`) and pin its roots (`trustedOnchainRoots`).
 * - Tier 2 (`FRAUD_PROVABLE_ATTESTATION`): Raw L1 Solana account reads. Reconstructs BOTH
 *   `BLOOD_ACCOUNT_STATE_V2` (`accountHash`) and `BLOOD_PROOF_RECEIPT_V2` (`payloadHash`)
 *   from the proof's own user-visible fields and verifies the pinned Blood Ed25519 signature
 *   over the rebuilt digest. Every top-level field outside `unverified` is cryptographically
 *   bound; any unknown or tampered signed field fails closed (`valid: false`).
 */

export type BytesInput = Uint8Array | string;
export type U64Input = bigint | number | string;

export type BloodProofTier =
  | "L1_CRYPTOGRAPHIC_PROOF"
  | "L1_POSEIDON_MERKLE_PROOF"
  | "FRAUD_PROVABLE_ATTESTATION";

export const PROOF_TIERS = {
  L1_CRYPTOGRAPHIC_PROOF: "L1_CRYPTOGRAPHIC_PROOF",
  L1_POSEIDON_MERKLE_PROOF: "L1_POSEIDON_MERKLE_PROOF",
  FRAUD_PROVABLE_ATTESTATION: "FRAUD_PROVABLE_ATTESTATION",
} as const;

/** Official pinned Blood Client Mainnet Ed25519 attestation public key for Tier-2 receipts. */
export const BLOOD_MAINNET_ATTESTATION_PUBKEY = "5WyFkG44zGTj5GjZbAoiKuTcDvAjuLZ78Jgmay9sKvcm";

/** Exact Solana shred leaf hash prefix matching `node/shred.blood`. */
export const SOLANA_MERKLE_SHREDS_LEAF_PREFIX = "\x00SOLANA_MERKLE_SHREDS_LEAF";

/** Exact Solana shred/block_id internal node hash prefix matching `node/shred.blood`. */
export const SOLANA_MERKLE_SHREDS_NODE_PREFIX = "\x01SOLANA_MERKLE_SHREDS_NODE";

/** Solana 20-byte truncated Merkle branch step size (`STEP = 20` in `node/shred.blood`). */
export const MERKLE_STEP_BYTES = 20;

/** Canonical domain prefix for V2 full-field account state commitments (`state/pkg/proof/tier2.blood`). */
export const ACCOUNT_STATE_V2_DOMAIN = "BLOOD_ACCOUNT_STATE_V2";

/** Canonical domain prefix for V2 non-repudiable Blood account receipts (`state/pkg/proof/tier2.blood`). */
export const PROOF_RECEIPT_V2_DOMAIN = "BLOOD_PROOF_RECEIPT_V2";

/** Solana Chained Merkle data shred wire size & header offsets (`node/shred.blood`). */
export const SOLANA_DATA_SHRED_SIZE = 1203;
export const SOLANA_SHRED_SEAL_LEN = 64;
export const SOLANA_DATA_SHRED_HEADER_LEN = 88;
export const SOLANA_FEC_SET_DATA_SHREDS = 32;

/** The program that keeps the trees of Light, and the owner of their accounts. */
export const LIGHT_COMPRESSION_PROGRAM_ID = "compr6CUsB5m2jS4Y3831ztGSTnDpnKJTKS95d64XVq";
/** The authority that all trees of Light name. Who has a tree of his own there can put into it whatever he likes. */
const LIGHT_TREE_AUTHORITY = "24rt4RgeyjUCWGS2eF7L7gyNMuz6JWdqYpAvb1KRoHxs";
const LIGHT_STATE_TREE_DISCRIMINATOR = "ac2bacba1d49db54";

const MAX_U64 = 0xffff_ffff_ffff_ffffn;
const EMPTY_SHA256_HEX = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const TEXT_ENCODER = new TextEncoder();
const LEAF_PREFIX_BYTES = TEXT_ENCODER.encode(SOLANA_MERKLE_SHREDS_LEAF_PREFIX);
const NODE_PREFIX_BYTES = TEXT_ENCODER.encode(SOLANA_MERKLE_SHREDS_NODE_PREFIX);
const ACCOUNT_STATE_V2_BYTES = TEXT_ENCODER.encode(ACCOUNT_STATE_V2_DOMAIN);
const PROOF_RECEIPT_V2_BYTES = TEXT_ENCODER.encode(PROOF_RECEIPT_V2_DOMAIN);

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Int8Array(128).fill(-1);
for (let i = 0; i < BASE58_ALPHABET.length; i += 1) {
  BASE58_MAP[BASE58_ALPHABET.charCodeAt(i)] = i;
}

const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_MAP = new Int8Array(128).fill(-1);
for (let i = 0; i < BASE64_ALPHABET.length; i += 1) {
  BASE64_MAP[BASE64_ALPHABET.charCodeAt(i)] = i;
}

const HEX_CHARS = "0123456789abcdef";

function nowMs(): number {
  if (typeof performance !== "undefined" && typeof performance.now === "function") {
    return performance.now();
  }
  return Date.now();
}

function roundMs(ms: number): number {
  return Math.round(Math.max(0, ms) * 1000) / 1000;
}

function getSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("WebCrypto crypto.subtle is not available in this runtime.");
  }
  return subtle;
}

/** Copies bytes into a fresh ArrayBuffer-backed Uint8Array for strict TS 5.9 BufferSource compatibility. */
function toBufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  out.set(bytes);
  return out;
}

function concatBytes(...chunks: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (const chunk of chunks) total += chunk.byteLength;
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function parseU64(value: unknown, label: string): bigint {
  if (typeof value === "bigint") {
    if (value < 0n || value > MAX_U64) {
      throw new Error(`${label} out of u64 range: ${value.toString()}`);
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new Error(`${label} must be a non-negative safe integer (use decimal string or bigint above MAX_SAFE_INTEGER)`);
    }
    return BigInt(value);
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!/^(0|[1-9][0-9]*)$/.test(trimmed)) {
      throw new Error(`${label} must be a canonical unsigned decimal integer string`);
    }
    const parsed = BigInt(trimmed);
    if (parsed < 0n || parsed > MAX_U64) {
      throw new Error(`${label} out of u64 range: ${trimmed}`);
    }
    return parsed;
  }
  throw new Error(`${label} must be a u64 (bigint, safe integer, or decimal string)`);
}

function writeU64LE(buf: Uint8Array, offset: number, value: U64Input): void {
  const v = parseU64(value, "u64");
  let cur = v;
  for (let i = 0; i < 8; i += 1) {
    buf[offset + i] = Number(cur & 0xffn);
    cur >>= 8n;
  }
}

function writeU32LE(buf: Uint8Array, offset: number, value: number): void {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff_ffff) {
    throw new Error(`u32 value out of range: ${value}`);
  }
  buf[offset] = value & 0xff;
  buf[offset + 1] = (value >>> 8) & 0xff;
  buf[offset + 2] = (value >>> 16) & 0xff;
  buf[offset + 3] = (value >>> 24) & 0xff;
}

function readU16LE(buf: Uint8Array, offset: number): number {
  return buf[offset] | (buf[offset + 1] << 8);
}

function readU32LE(buf: Uint8Array, offset: number): number {
  return (
    (buf[offset] |
      (buf[offset + 1] << 8) |
      (buf[offset + 2] << 16) |
      (buf[offset + 3] << 24)) >>>
    0
  );
}

function readU64LE(buf: Uint8Array, offset: number): bigint {
  let out = 0n;
  for (let i = 7; i >= 0; i -= 1) {
    out = (out << 8n) | BigInt(buf[offset + i]);
  }
  return out;
}

function isAllZero(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.byteLength; i += 1) {
    if (bytes[i] !== 0) return false;
  }
  return true;
}

function findUnknownKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>): string[] {
  const unknown: string[] = [];
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      unknown.push(key);
    }
  }
  return unknown;
}

// ============================================================================
// Pure Zero-Dependency Codecs (Base58, Hex, Base64)
// ============================================================================

/** Encodes raw bytes into canonical Solana Base58. */
export function encodeBase58(bytes: Uint8Array): string {
  if (bytes.byteLength === 0) return "";
  let zeros = 0;
  while (zeros < bytes.byteLength && bytes[zeros] === 0) zeros += 1;
  let value = 0n;
  for (let i = zeros; i < bytes.byteLength; i += 1) {
    value = (value << 8n) | BigInt(bytes[i]);
  }
  let encoded = "";
  while (value > 0n) {
    encoded = BASE58_ALPHABET[Number(value % 58n)] + encoded;
    value /= 58n;
  }
  return "1".repeat(zeros) + encoded;
}

/** Decodes canonical Solana Base58 into raw bytes, preserving leading zero bytes. */
export function decodeBase58(text: string): Uint8Array {
  if (typeof text !== "string" || text.length === 0) {
    throw new Error("Base58 string cannot be empty.");
  }
  let zeros = 0;
  while (zeros < text.length && text.charCodeAt(zeros) === 49 /* '1' */) zeros += 1;
  let value = 0n;
  for (let i = zeros; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    const digit = code < 128 ? BASE58_MAP[code] : -1;
    if (digit < 0) {
      throw new Error(`Invalid Base58 character at index ${i}.`);
    }
    value = value * 58n + BigInt(digit);
  }
  const tail: number[] = [];
  while (value > 0n) {
    tail.push(Number(value & 0xffn));
    value >>= 8n;
  }
  const out = new Uint8Array(zeros + tail.length);
  for (let i = 0; i < tail.length; i += 1) {
    out[zeros + i] = tail[tail.length - 1 - i];
  }
  return out;
}

/** Encodes raw bytes into lowercase hexadecimal. */
export function encodeHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i += 1) {
    const b = bytes[i];
    out += HEX_CHARS[(b >>> 4) & 0x0f] + HEX_CHARS[b & 0x0f];
  }
  return out;
}

/** Decodes hexadecimal (with optional `0x` prefix) into raw bytes. */
export function decodeHex(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error("Invalid hexadecimal byte string.");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.byteLength; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Encodes raw bytes into standard Base64 without external dependencies. */
export function encodeBase64(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i += 3) {
    const b0 = bytes[i];
    const has1 = i + 1 < bytes.byteLength;
    const has2 = i + 2 < bytes.byteLength;
    const b1 = has1 ? bytes[i + 1] : 0;
    const b2 = has2 ? bytes[i + 2] : 0;
    const trip = (b0 << 16) | (b1 << 8) | b2;
    out += BASE64_ALPHABET[(trip >>> 18) & 0x3f];
    out += BASE64_ALPHABET[(trip >>> 12) & 0x3f];
    out += has1 ? BASE64_ALPHABET[(trip >>> 6) & 0x3f] : "=";
    out += has2 ? BASE64_ALPHABET[trip & 0x3f] : "=";
  }
  return out;
}

/** Decodes standard Base64 into raw bytes without external dependencies. */
export function decodeBase64(b64: string): Uint8Array {
  const clean = b64.trim();
  if (clean.length === 0 || clean.length % 4 !== 0) {
    throw new Error("Invalid Base64 byte string.");
  }
  const pad = clean.endsWith("==") ? 2 : clean.endsWith("=") ? 1 : 0;
  const outLen = (clean.length / 4) * 3 - pad;
  const out = new Uint8Array(outLen);
  let outPos = 0;
  for (let i = 0; i < clean.length; i += 4) {
    const c0 = clean.charCodeAt(i);
    const c1 = clean.charCodeAt(i + 1);
    const c2 = clean.charCodeAt(i + 2);
    const c3 = clean.charCodeAt(i + 3);
    const v0 = c0 < 128 ? BASE64_MAP[c0] : -1;
    const v1 = c1 < 128 ? BASE64_MAP[c1] : -1;
    const v2 = c2 === 61 ? 0 : c2 < 128 ? BASE64_MAP[c2] : -1;
    const v3 = c3 === 61 ? 0 : c3 < 128 ? BASE64_MAP[c3] : -1;
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      throw new Error("Invalid Base64 character.");
    }
    const trip = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    if (outPos < outLen) out[outPos++] = (trip >>> 16) & 0xff;
    if (outPos < outLen) out[outPos++] = (trip >>> 8) & 0xff;
    if (outPos < outLen) out[outPos++] = trip & 0xff;
  }
  return out;
}

/**
 * Normalizes a `Uint8Array`, `0x`-prefixed or exact-width hex string, or Base58 string
 * into raw bytes, optionally validating an exact byte length.
 */
export function decodeBytes(input: BytesInput, expectedLength?: number): Uint8Array {
  let bytes: Uint8Array;
  if (input instanceof Uint8Array) {
    bytes = input;
  } else if (typeof input === "string") {
    const trimmed = input.trim();
    if (trimmed.startsWith("0x") || trimmed.startsWith("0X")) {
      bytes = decodeHex(trimmed);
    } else if (
      expectedLength !== undefined &&
      trimmed.length === expectedLength * 2 &&
      /^[0-9a-fA-F]+$/.test(trimmed)
    ) {
      bytes = decodeHex(trimmed);
    } else if (
      expectedLength === undefined &&
      trimmed.length >= 40 &&
      trimmed.length % 2 === 0 &&
      /^[0-9a-fA-F]+$/.test(trimmed) &&
      (trimmed.length === 40 || trimmed.length === 64 || trimmed.length === 128)
    ) {
      bytes = decodeHex(trimmed);
    } else {
      bytes = decodeBase58(trimmed);
    }
  } else {
    throw new Error("Expected Uint8Array, hex string, or Base58 string.");
  }

  if (expectedLength !== undefined && bytes.byteLength !== expectedLength) {
    throw new Error(`Expected ${expectedLength} bytes, received ${bytes.byteLength} bytes.`);
  }
  return bytes;
}

/** Constant-time byte array equality check. */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/** Standard WebCrypto SHA-256 digest (32 bytes). */
export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await getSubtle().digest("SHA-256", toBufferSource(data));
  return new Uint8Array(digest);
}

// ============================================================================
// Solana Merkle Data Shred Parser (`node/shred.blood` parity)
// ============================================================================

export interface ParsedSolanaDataShred {
  variant: number;
  proofSteps: number;
  proofOff: number;
  chained: boolean;
  maxDataEnd: number;
  slot: bigint;
  shredIndex: number;
  shredIndexInSet: number;
  fecSetIndex: number;
  flags: number;
  dataEnd: number;
  /** Bytes `[0..64]`: leader Ed25519 signature over the FEC set root. */
  headerSeal: Uint8Array;
  /** Bytes `[64..proofOff]`: exact slice hashed by `SOLANA_MERKLE_SHREDS_LEAF`. */
  leafPayload: Uint8Array;
  /** Bytes `[88..dataEnd]`: clean entry payload bytes with header & trailer stripped. */
  dataPayload: Uint8Array;
  /** Bytes `[proofOff-32..proofOff]` for chained variants (`0x9*`/`0xb*`), else null. */
  chainedRoot: Uint8Array | null;
}

/**
 * Parses and validates a raw Solana Merkle data shred (`1203` bytes full wire shred or
 * `proofOff` bytes trimmed shred) matching `node/shred.blood::read_shred` byte-for-byte.
 */
export function parseSolanaDataShred(raw: Uint8Array): ParsedSolanaDataShred {
  if (!(raw instanceof Uint8Array) || raw.byteLength < SOLANA_DATA_SHRED_HEADER_LEN) {
    throw new Error(`Truncated Solana data shred (${raw?.byteLength ?? 0} bytes).`);
  }
  const variant = raw[SOLANA_SHRED_SEAL_LEN];
  const kindNibble = variant & 0xf0;
  const proofSteps = variant & 0x0f;
  let proofOff: number;
  let chained: boolean;
  if (kindNibble === 0x80) {
    proofOff = SOLANA_DATA_SHRED_SIZE - proofSteps * MERKLE_STEP_BYTES;
    chained = false;
  } else if (kindNibble === 0x90) {
    proofOff = SOLANA_DATA_SHRED_SIZE - proofSteps * MERKLE_STEP_BYTES;
    chained = true;
  } else if (kindNibble === 0xb0) {
    proofOff = SOLANA_DATA_SHRED_SIZE - 64 - proofSteps * MERKLE_STEP_BYTES;
    chained = true;
  } else {
    throw new Error(`Unsupported Solana Merkle data shred variant 0x${variant.toString(16)}.`);
  }

  const minProofOff = SOLANA_DATA_SHRED_HEADER_LEN + (chained ? 32 : 0);
  if (proofOff < minProofOff) {
    throw new Error(`Invalid shred proof offset ${proofOff} for variant 0x${variant.toString(16)}.`);
  }
  if (raw.byteLength !== SOLANA_DATA_SHRED_SIZE && raw.byteLength !== proofOff) {
    throw new Error(
      `Invalid Solana data shred length ${raw.byteLength} (expected ${SOLANA_DATA_SHRED_SIZE} or ${proofOff}).`,
    );
  }

  const maxDataEnd = chained ? proofOff - 32 : proofOff;
  const slot = readU64LE(raw, 65);
  const shredIndex = readU32LE(raw, 73);
  const fecSetIndex = readU32LE(raw, 79);
  const flags = raw[85];
  const dataEnd = readU16LE(raw, 86);

  if (dataEnd < SOLANA_DATA_SHRED_HEADER_LEN || dataEnd > maxDataEnd) {
    throw new Error(
      `Shred data end ${dataEnd} out of bounds [${SOLANA_DATA_SHRED_HEADER_LEN}..${maxDataEnd}].`,
    );
  }
  const shredIndexInSet = shredIndex % SOLANA_FEC_SET_DATA_SHREDS;
  if (fecSetIndex !== shredIndex - shredIndexInSet) {
    throw new Error(
      `Shred header fecSetIndex ${fecSetIndex} inconsistent with shredIndex ${shredIndex}.`,
    );
  }

  return {
    variant,
    proofSteps,
    proofOff,
    chained,
    maxDataEnd,
    slot,
    shredIndex,
    shredIndexInSet,
    fecSetIndex,
    flags,
    dataEnd,
    headerSeal: raw.subarray(0, SOLANA_SHRED_SEAL_LEN),
    leafPayload: raw.subarray(SOLANA_SHRED_SEAL_LEN, proofOff),
    dataPayload: raw.subarray(SOLANA_DATA_SHRED_HEADER_LEN, dataEnd),
    chainedRoot: chained ? raw.subarray(proofOff - 32, proofOff) : null,
  };
}

/** Levels of the tree over the 32 data and 32 coding shreds of an FEC set. */
const SHRED_TREE_LEVELS = 6;
/** A block has at most this many data shreds. */
const MAX_DATA_SHREDS = 32_768;
/** The last shred of an entry batch, and of the block, says so in its header. */
const SHRED_ENDS_BATCH = 0x40;
const SHRED_ENDS_BLOCK = 0x80;

/** A whole data shred, and what follows from its own bytes. */
interface WholeDataShred extends ParsedSolanaDataShred {
  chainedRoot: Uint8Array;
  /** Which FEC set of the block it belongs to, counted from 0. */
  fecIndex: number;
  /** The root of this set, which the shred leads to by the siblings that it carries itself. */
  fecRoot: Uint8Array;
}

/**
 * Reads a whole data shred and follows its own Merkle branch to the root of its FEC set. Refuses exactly what
 * `node/shred.blood::read_shred` refuses, so a proof never rests on a shred that a validator throws away.
 */
async function readWholeDataShred(raw: Uint8Array): Promise<WholeDataShred> {
  if (raw.byteLength !== SOLANA_DATA_SHRED_SIZE) {
    throw new Error(`A whole data shred has ${SOLANA_DATA_SHRED_SIZE} bytes, not ${raw.byteLength}.`);
  }
  const shred = parseSolanaDataShred(raw);
  const { chainedRoot, flags, shredIndex, shredIndexInSet } = shred;
  if (chainedRoot === null || shred.proofSteps !== SHRED_TREE_LEVELS) {
    throw new Error(`Unsupported Solana Merkle data shred variant 0x${shred.variant.toString(16)}.`);
  }
  const parentOffset = readU16LE(raw, 83);
  if (shredIndex >= MAX_DATA_SHREDS || parentOffset === 0 || BigInt(parentOffset) > shred.slot) {
    throw new Error(`Shred #${shredIndex} has an index or a parent that no block can have.`);
  }
  const endsBatch = (flags & SHRED_ENDS_BATCH) !== 0;
  const endsBlock = (flags & SHRED_ENDS_BLOCK) !== 0;
  if ((endsBatch && shredIndexInSet !== SOLANA_FEC_SET_DATA_SHREDS - 1) || (endsBlock && !endsBatch)) {
    throw new Error(`Shred #${shredIndex} ends a batch or the block in the middle of its FEC set.`);
  }
  let fecRoot = await shredLeafHash(shred.leafPayload);
  for (let level = 0; level < SHRED_TREE_LEVELS; level += 1) {
    const at = shred.proofOff + level * MERKLE_STEP_BYTES;
    const sibling = raw.subarray(at, at + MERKLE_STEP_BYTES);
    fecRoot =
      ((shredIndexInSet >>> level) & 1) === 0
        ? await merkleTreeNode(fecRoot, sibling)
        : await merkleTreeNode(sibling, fecRoot);
  }
  return { ...shred, chainedRoot, fecIndex: shred.fecSetIndex / SOLANA_FEC_SET_DATA_SHREDS, fecRoot };
}

/** Levels of the `block_id` tree: one leaf for every FEC set and one more for the parent of the block. */
function blockIdTreeLevels(fecCount: number): number {
  let levels = 0;
  for (let nodes = fecCount + 1; nodes > 1; nodes = Math.ceil(nodes / 2)) levels += 1;
  return levels;
}

function decodeRawShredInput(leaf: {
  shredBytesHex?: string;
  shredBytesBase64?: string;
  shredPayload?: BytesInput;
}): Uint8Array {
  let raw: Uint8Array | null = null;
  if (leaf.shredBytesHex !== undefined) {
    raw = decodeHex(leaf.shredBytesHex);
  }
  if (leaf.shredBytesBase64 !== undefined) {
    const b64Bytes = decodeBase64(leaf.shredBytesBase64);
    if (raw !== null && !constantTimeEqual(raw, b64Bytes)) {
      throw new Error("shredBytesHex and shredBytesBase64 disagree.");
    }
    raw = b64Bytes;
  }
  if (leaf.shredPayload !== undefined) {
    const payloadBytes =
      leaf.shredPayload instanceof Uint8Array
        ? leaf.shredPayload
        : decodeHex(leaf.shredPayload);
    if (raw !== null && !constantTimeEqual(raw, payloadBytes)) {
      throw new Error("shredPayload disagrees with shredBytesHex/shredBytesBase64.");
    }
    raw = payloadBytes;
  }
  if (raw === null) {
    throw new Error("Missing raw shred bytes (shredBytesHex / shredBytesBase64 / shredPayload).");
  }
  return raw;
}

// ============================================================================
// Solana Transactions & Entry Batches (`node/transaction.blood`, `node/block.blood` parity)
// ============================================================================

/** Largest transaction of the two older formats, and of transaction v1 (SIMD-0385). */
const MAX_TRANSACTION_LEN = 1_232;
const MAX_TRANSACTION_V1_LEN = 4_096;
const TRANSACTION_V1_PREFIX = 0x81;

/** Reads bytes from front to back and throws where they end too early. */
class WireReader {
  readonly bytes: Uint8Array;
  at = 0;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
  }

  take(length: number): Uint8Array {
    const from = this.at;
    if (length > this.bytes.byteLength - from) {
      throw new Error(`The bytes end at ${this.bytes.byteLength}, but ${length} more were due from ${from} on.`);
    }
    this.at = from + length;
    return this.bytes.subarray(from, this.at);
  }

  u8(): number {
    return this.take(1)[0];
  }

  u64(): bigint {
    return readU64LE(this.take(8), 0);
  }

  /** A length of at most 16 bits as LEB128, and only in its shortest form. */
  shortLength(): number {
    let value = 0;
    for (let shift = 0; shift < 16; shift += 7) {
      const byte = this.u8();
      value |= (byte & 0x7f) << shift;
      if (value > 0xffff || (byte === 0 && shift > 0)) break;
      if ((byte & 0x80) === 0) return value;
    }
    throw new Error(`Invalid compact length at byte ${this.at - 1}.`);
  }
}

export interface ParsedSolanaTransaction {
  /** The whole transaction as it lies in the block, which is also how it goes over the wire. */
  bytes: Uint8Array;
  /** The part that its signers have signed. */
  message: Uint8Array;
  /** The keys that have to sign, in order. The first one pays the fee. */
  signers: Uint8Array[];
  /** Their signatures in the same order. The first one is the id of the transaction. */
  signatures: Uint8Array[];
}

function cutInPieces(bytes: Uint8Array, length: number): Uint8Array[] {
  const pieces: Uint8Array[] = [];
  for (let at = 0; at < bytes.byteLength; at += length) {
    pieces.push(bytes.subarray(at, at + length));
  }
  return pieces;
}

function malformedTransaction(from: number, why: string): Error {
  return new Error(`Malformed transaction at byte ${from}: ${why}.`);
}

/** Reads a transaction from the entries, and refuses exactly what `node/transaction.blood::read_transaction` refuses. */
function readTransaction(r: WireReader): ParsedSolanaTransaction {
  const from = r.at;
  const signatureCount = r.u8();
  if (signatureCount === TRANSACTION_V1_PREFIX) return readTransactionV1(r, from);
  if (signatureCount === 0 || signatureCount > 0x7f) {
    throw malformedTransaction(from, `it cannot have ${signatureCount} signatures`);
  }
  const signatures = r.take(signatureCount * 64);
  const messageFrom = r.at;
  const lead = r.u8();
  if (lead > 0x80) throw malformedTransaction(from, `unknown version ${lead - 0x80}`);
  const versioned = lead === 0x80;
  const signerCount = versioned ? r.u8() : lead;
  const readonlySigners = r.u8();
  const readonlyOthers = r.u8();
  const keyCount = r.shortLength();
  if (
    signerCount !== signatureCount ||
    readonlySigners >= signerCount ||
    signerCount + readonlyOthers > keyCount
  ) {
    throw malformedTransaction(from, "the counts at the top of its message do not fit together");
  }
  const signers = r.take(keyCount * 32).subarray(0, signerCount * 32);
  r.take(32); // the recent blockhash
  let highestAccount = 0;
  for (let left = r.shortLength(); left > 0; left -= 1) {
    const program = r.u8();
    if (program === 0 || program >= keyCount) {
      throw malformedTransaction(from, `an instruction calls account ${program}`);
    }
    for (const account of r.take(r.shortLength())) {
      highestAccount = Math.max(highestAccount, account);
    }
    r.take(r.shortLength());
  }
  let accountCount = keyCount;
  if (versioned) {
    for (let left = r.shortLength(); left > 0; left -= 1) {
      r.take(32); // the address of the table
      const writable = r.take(r.shortLength()).byteLength;
      const readonly = r.take(r.shortLength()).byteLength;
      if (writable + readonly === 0) throw malformedTransaction(from, "a lookup table that nothing is looked up in");
      accountCount += writable + readonly;
    }
  }
  if (highestAccount >= accountCount || accountCount > 256) {
    throw malformedTransaction(from, "an instruction names an account that it does not have");
  }
  if (r.at - from > MAX_TRANSACTION_LEN) throw malformedTransaction(from, `${r.at - from} bytes are too many`);
  return {
    bytes: r.bytes.subarray(from, r.at),
    message: r.bytes.subarray(messageFrom, r.at),
    signers: cutInPieces(signers, 32),
    signatures: cutInPieces(signatures, 64),
  };
}

/** Transaction v1 (SIMD-0385): the message first, its lists cut in columns, and the signatures behind it. */
function readTransactionV1(r: WireReader, from: number): ParsedSolanaTransaction {
  const signerCount = r.u8();
  const readonlySigners = r.u8();
  const readonlyOthers = r.u8();
  const settings = readU32LE(r.take(4), 0);
  // Five settings exist, and the first two make one number.
  if (settings > 0x1f || (settings & 1) !== ((settings >>> 1) & 1)) {
    throw malformedTransaction(from, `unknown settings 0x${settings.toString(16)}`);
  }
  r.take(32); // the recent blockhash
  const instructionCount = r.u8();
  const keyCount = r.u8();
  if (readonlySigners >= signerCount || keyCount > 64 || signerCount + readonlyOthers > keyCount) {
    throw malformedTransaction(from, "the counts at the top of its message do not fit together");
  }
  const signers = r.take(keyCount * 32).subarray(0, signerCount * 32);
  for (let bit = 0; bit < 5; bit += 1) {
    if (((settings >>> bit) & 1) === 1) r.take(4);
  }
  const heads = r.take(instructionCount * 4);
  for (let head = 0; head < heads.byteLength; head += 4) {
    const program = heads[head];
    if (program === 0 || program >= keyCount || r.take(heads[head + 1]).some((account) => account >= keyCount)) {
      throw malformedTransaction(from, "an instruction names an account that it does not have");
    }
    r.take(readU16LE(heads, head + 2));
  }
  const message = r.bytes.subarray(from, r.at);
  const signatures = r.take(signerCount * 64);
  if (r.at - from > MAX_TRANSACTION_V1_LEN) throw malformedTransaction(from, `${r.at - from} bytes are too many`);
  return {
    bytes: r.bytes.subarray(from, r.at),
    message,
    signers: cutInPieces(signers, 32),
    signatures: cutInPieces(signatures, 64),
  };
}

/** Parses the wire bytes of one transaction, in any of Solana's three formats (legacy, v0, v1). */
export function parseSolanaTransaction(raw: Uint8Array): ParsedSolanaTransaction {
  const r = new WireReader(raw);
  const transaction = readTransaction(r);
  if (r.at !== raw.byteLength) throw malformedTransaction(0, `${raw.byteLength - r.at} bytes are left behind it`);
  return transaction;
}

/** A transaction at its place in an entry batch. */
interface PlacedTransaction {
  transaction: ParsedSolanaTransaction;
  /** Its entry in the batch and its place in this entry, both counted from 1. */
  entry: number;
  place: number;
  /** Where its last byte ends in the batch. */
  end: number;
}

/**
 * Reads an entry batch from its first byte up to the transaction with this id: a count of entries, and in each entry
 * a count of hashes, a hash, a count of transactions and these transactions. Whatever lies behind the counted ones,
 * or inside a transaction, is none of them, even if it looks like one.
 */
function findInEntryBatch(batch: Uint8Array, id: Uint8Array): PlacedTransaction | null {
  const r = new WireReader(batch);
  const entryCount = r.u64();
  for (let entry = 1; BigInt(entry) <= entryCount; entry += 1) {
    r.take(8 + 32); // how many hashes, and the last one
    const transactionCount = r.u64();
    for (let place = 1; BigInt(place) <= transactionCount; place += 1) {
      const transaction = readTransaction(r);
      if (constantTimeEqual(transaction.signatures[0], id)) {
        return { transaction, entry, place, end: r.at };
      }
    }
  }
  return null;
}

// ============================================================================
// Solana Shred & `block_id` 20-Byte-Truncated SHA-256 Merkle Tree
// Exact bit-for-bit parity with `node/shred.blood` (`shred_leaf_hash`, `tree_node`, `block_id`).
// ============================================================================

/** Computes `SHA-256("\x00SOLANA_MERKLE_SHREDS_LEAF" || payload)`. */
export async function shredLeafHash(payload: Uint8Array): Promise<Uint8Array> {
  return sha256(concatBytes(LEAF_PREFIX_BYTES, payload));
}

/**
 * Joins two Solana shred/block_id Merkle nodes, truncating each child to its first 20 bytes:
 * `SHA-256("\x01SOLANA_MERKLE_SHREDS_NODE" || left[0..20] || right[0..20])`.
 */
export async function merkleTreeNode(left: Uint8Array, right: Uint8Array): Promise<Uint8Array> {
  if (left.byteLength < MERKLE_STEP_BYTES || right.byteLength < MERKLE_STEP_BYTES) {
    throw new Error(`Merkle node inputs must be at least ${MERKLE_STEP_BYTES} bytes.`);
  }
  return sha256(
    concatBytes(
      NODE_PREFIX_BYTES,
      left.subarray(0, MERKLE_STEP_BYTES),
      right.subarray(0, MERKLE_STEP_BYTES),
    ),
  );
}

/**
 * Computes the trailing parent-binding leaf appended to Solana's `block_id` tree
 * (exact match to `node/shred.blood::block_id`):
 * `SHA-256(parent_slot_u64_le || parent_block_id_32B || fec_roots_len_u32_le)`.
 */
export async function computeParentTieLeaf(
  parentSlot: bigint | number,
  parentBlockId: BytesInput,
  fecRootCount: number,
): Promise<Uint8Array> {
  const parentIdBytes = decodeBytes(parentBlockId, 32);
  const last = new Uint8Array(44);
  writeU64LE(last, 0, parentSlot);
  last.set(parentIdBytes, 8);
  writeU32LE(last, 40, fecRootCount);
  return sha256(last);
}

/**
 * Computes Solana's `block_id` Merkle root over all FEC set roots plus the trailing
 * parent-tie leaf, matching `node/shred.blood::block_id` bit-for-bit.
 */
export async function computeBlockId(
  fecRoots: readonly BytesInput[],
  parentSlot: bigint | number,
  parentBlockId: BytesInput,
): Promise<Uint8Array> {
  const leaves: Uint8Array[] = [];
  for (const root of fecRoots) {
    leaves.push(decodeBytes(root, 32));
  }
  leaves.push(await computeParentTieLeaf(parentSlot, parentBlockId, fecRoots.length));

  let level = leaves;
  while (level.length > 1) {
    const above: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : level[i];
      above.push(await merkleTreeNode(left, right));
    }
    level = above;
  }
  return level[0];
}

export interface ExtractedBlockIdBranch {
  blockId: Uint8Array;
  branch20B: Uint8Array[];
  leafCount: number;
}

/**
 * Builds the `block_id` tree and extracts the exact 20-byte-truncated sibling branch
 * authenticating leaf `fecIndex`.
 */
export async function extractBlockIdBranch(
  fecRoots: readonly BytesInput[],
  parentSlot: bigint | number,
  parentBlockId: BytesInput,
  fecIndex: number,
): Promise<ExtractedBlockIdBranch> {
  const leafCount = fecRoots.length + 1;
  if (!Number.isInteger(fecIndex) || fecIndex < 0 || fecIndex >= leafCount) {
    throw new Error(`fecIndex ${fecIndex} out of bounds for ${leafCount} leaves.`);
  }
  const leaves: Uint8Array[] = [];
  for (const root of fecRoots) {
    leaves.push(decodeBytes(root, 32));
  }
  leaves.push(await computeParentTieLeaf(parentSlot, parentBlockId, fecRoots.length));

  const branch20B: Uint8Array[] = [];
  let level = leaves;
  let idx = fecIndex;

  while (level.length > 1) {
    const siblingIdx = (idx & 1) === 0 ? (idx + 1 < level.length ? idx + 1 : idx) : idx - 1;
    branch20B.push(level[siblingIdx].slice(0, MERKLE_STEP_BYTES));

    const above: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : level[i];
      above.push(await merkleTreeNode(left, right));
    }
    level = above;
    idx = Math.floor(idx / 2);
  }

  return { blockId: level[0], branch20B, leafCount };
}

/** Builds a 20-byte-truncated Merkle tree over arbitrary 32-byte leaves and extracts a branch. */
export async function extractMerkleBranch(
  leaves: readonly BytesInput[],
  leafIndex: number,
): Promise<{ root: Uint8Array; branch20B: Uint8Array[] }> {
  if (leaves.length === 0) {
    throw new Error("Merkle tree requires at least one leaf.");
  }
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= leaves.length) {
    throw new Error(`leafIndex ${leafIndex} out of bounds for ${leaves.length} leaves.`);
  }
  let level = leaves.map((leaf) => decodeBytes(leaf, 32));
  const branch20B: Uint8Array[] = [];
  let idx = leafIndex;

  while (level.length > 1) {
    const siblingIdx = (idx & 1) === 0 ? (idx + 1 < level.length ? idx + 1 : idx) : idx - 1;
    branch20B.push(level[siblingIdx].slice(0, MERKLE_STEP_BYTES));
    const above: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : level[i];
      above.push(await merkleTreeNode(left, right));
    }
    level = above;
    idx = Math.floor(idx / 2);
  }

  return { root: level[0], branch20B };
}

export interface MerkleStepTrace {
  step: number;
  side: "left" | "right";
  sibling20BHex: string;
  parentHashHex: string;
}

export interface BlockIdBranchResult {
  ok: boolean;
  elapsedMs: number;
  computedBlockIdHex: string;
  computedBlockIdBase58: string;
  expectedBlockIdHex: string;
  expectedBlockIdBase58: string;
  steps: MerkleStepTrace[];
  detail: string;
}

export interface BlockIdBranchStepInput {
  sibling?: BytesInput;
  siblingHex?: string;
  isRight?: boolean;
}

export type BranchStepInput = BytesInput | BlockIdBranchStepInput;

const ALLOWED_BRANCH_STEP_KEYS = new Set(["sibling", "siblingHex", "isRight"]);

function decodeBranchStep(
  entry: BranchStepInput,
  step: number,
  expectedCurIsLeft: boolean,
): { sibling: Uint8Array; curIsLeft: boolean } {
  if (typeof entry === "object" && entry !== null && !(entry instanceof Uint8Array)) {
    const unknown = findUnknownKeys(entry as Record<string, unknown>, ALLOWED_BRANCH_STEP_KEYS);
    if (unknown.length > 0) {
      throw new Error(`Unknown branch step key(s) at step ${step}: ${unknown.join(", ")}`);
    }
    let sibFromHex: Uint8Array | null = null;
    let sibFromField: Uint8Array | null = null;
    if (entry.siblingHex !== undefined) {
      sibFromHex = decodeBytes(entry.siblingHex, MERKLE_STEP_BYTES);
    }
    if (entry.sibling !== undefined) {
      sibFromField = decodeBytes(entry.sibling, MERKLE_STEP_BYTES);
    }
    if (sibFromHex !== null && sibFromField !== null && !constantTimeEqual(sibFromHex, sibFromField)) {
      throw new Error(`Branch step ${step} sibling and siblingHex disagree.`);
    }
    const sibling = sibFromHex ?? sibFromField;
    if (!sibling) {
      throw new Error(`Missing sibling bytes at branch step ${step}`);
    }
    if (entry.isRight !== undefined) {
      if (typeof entry.isRight !== "boolean") {
        throw new Error(`Branch step ${step} isRight must be a boolean`);
      }
      if (entry.isRight !== expectedCurIsLeft) {
        throw new Error(
          `Branch step ${step} isRight (${String(entry.isRight)}) conflicts with leaf index parity (${String(expectedCurIsLeft)})`,
        );
      }
    }
    return { sibling, curIsLeft: expectedCurIsLeft };
  }
  return { sibling: decodeBytes(entry, MERKLE_STEP_BYTES), curIsLeft: expectedCurIsLeft };
}

/**
 * Verifies a 20-byte-truncated SHA-256 `SOLANA_MERKLE_SHREDS_NODE` inclusion branch
 * from `fecRoot` at leaf position `fecIndex` up to `expectedBlockId`.
 * Strictly enforces `fecIndex` bit-parity against every `isRight` step and checks
 * `sibling` == `siblingHex` when both encodings are supplied.
 */
export async function verifyBlockIdBranch(
  fecRoot: BytesInput,
  fecIndex: number,
  branch20B: readonly BranchStepInput[],
  expectedBlockId: BytesInput,
): Promise<BlockIdBranchResult> {
  const t0 = nowMs();
  try {
    if (!Number.isSafeInteger(fecIndex) || fecIndex < 0) {
      return {
        ok: false,
        elapsedMs: roundMs(nowMs() - t0),
        computedBlockIdHex: "",
        computedBlockIdBase58: "",
        expectedBlockIdHex: "",
        expectedBlockIdBase58: "",
        steps: [],
        detail: `Invalid fecIndex: ${String(fecIndex)}`,
      };
    }

    let cur = decodeBytes(fecRoot, 32);
    const expected = decodeBytes(expectedBlockId, 32);
    const steps: MerkleStepTrace[] = [];
    let idx = fecIndex;

    for (let step = 0; step < branch20B.length; step += 1) {
      const expectedCurIsLeft = (idx & 1) === 0;
      const { sibling, curIsLeft } = decodeBranchStep(branch20B[step], step, expectedCurIsLeft);
      cur = curIsLeft ? await merkleTreeNode(cur, sibling) : await merkleTreeNode(sibling, cur);
      steps.push({
        step,
        side: curIsLeft ? "left" : "right",
        sibling20BHex: encodeHex(sibling),
        parentHashHex: encodeHex(cur),
      });
      idx = Math.floor(idx / 2);
    }

    if (idx !== 0) {
      return {
        ok: false,
        elapsedMs: roundMs(nowMs() - t0),
        computedBlockIdHex: encodeHex(cur),
        computedBlockIdBase58: encodeBase58(cur),
        expectedBlockIdHex: encodeHex(expected),
        expectedBlockIdBase58: encodeBase58(expected),
        steps,
        detail: `fecIndex ${fecIndex} exceeds Merkle branch depth ${branch20B.length}`,
      };
    }

    const ok = constantTimeEqual(cur, expected);
    const elapsedMs = roundMs(nowMs() - t0);
    return {
      ok,
      elapsedMs,
      computedBlockIdHex: encodeHex(cur),
      computedBlockIdBase58: encodeBase58(cur),
      expectedBlockIdHex: encodeHex(expected),
      expectedBlockIdBase58: encodeBase58(expected),
      steps,
      detail: ok
        ? `Verified ${branch20B.length}-level 20B-truncated SOLANA_MERKLE_SHREDS_NODE branch to root`
        : "Computed Merkle root diverged from expected root",
    };
  } catch (err) {
    return {
      ok: false,
      elapsedMs: roundMs(nowMs() - t0),
      computedBlockIdHex: "",
      computedBlockIdBase58: "",
      expectedBlockIdHex: "",
      expectedBlockIdBase58: "",
      steps: [],
      detail: err instanceof Error ? err.message : "Failed to decode Merkle branch inputs",
    };
  }
}

// ============================================================================
// Real WebCrypto Ed25519 Signature Verification & V2 Account Receipt Codec
// ============================================================================

export interface SignatureVerifyResult {
  ok: boolean;
  elapsedMs: number;
  detail: string;
}

async function isEd25519Signature(
  pubkey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  const subtle = getSubtle();
  const key = await subtle.importKey("raw", toBufferSource(pubkey), { name: "Ed25519" }, false, ["verify"]);
  return subtle.verify("Ed25519", key, toBufferSource(signature), toBufferSource(message));
}

/**
 * Verifies a Solana leader's 64-byte Ed25519 signature over a 32-byte FEC set Merkle root
 * using standard WebCrypto (`crypto.subtle` Ed25519).
 */
export async function verifyLeaderFecSeal(
  leaderPubkey: BytesInput,
  fecRoot: BytesInput,
  fecSeal64: BytesInput,
): Promise<SignatureVerifyResult> {
  const t0 = nowMs();
  try {
    const pubBytes = decodeBytes(leaderPubkey, 32);
    const rootBytes = decodeBytes(fecRoot, 32);
    const sealBytes = decodeBytes(fecSeal64, 64);

    const ok = await isEd25519Signature(pubBytes, rootBytes, sealBytes);
    return {
      ok,
      elapsedMs: roundMs(nowMs() - t0),
      detail: ok
        ? `Ed25519 leader seal valid for ${encodeBase58(pubBytes).slice(0, 8)}...`
        : "Ed25519 leader seal verification failed (forged or mismatched FEC root)",
    };
  } catch (err) {
    return {
      ok: false,
      elapsedMs: roundMs(nowMs() - t0),
      detail: err instanceof Error ? err.message : "Invalid Ed25519 seal inputs",
    };
  }
}

/** Full user-visible account fields bound into `BLOOD_ACCOUNT_STATE_V2` (`state/pkg/proof/tier2.blood`). */
export interface AccountCommitmentV2Fields {
  pubkey: BytesInput;
  slot: U64Input;
  exists: boolean;
  accountSlot?: U64Input | null;
  lamports?: U64Input;
  owner?: BytesInput | null;
  executable?: boolean;
  rentEpoch?: U64Input;
  space?: U64Input;
  dataSha256?: BytesInput | null;
  sure: boolean;
  stale: boolean;
}

/**
 * Reconstructs `BLOOD_ACCOUNT_STATE_V2` (`accountHash`) byte-for-byte identical to
 * `state/pkg/proof/tier2.blood::compute_account_commitment_v2_full`:
 * `SHA-256("BLOOD_ACCOUNT_STATE_V2" || pubkey(32) || eff_slot(u64 LE) || exists(u8)`
 * `|| [if exists: acct.slot(u64 LE) || lamports(u64 LE) || owner(32) || executable(u8)`
 * `    || rent_epoch(u64 LE) || data_len(u64 LE) || data_sha256(32)]`
 * `|| sure(u8) || stale(u8))`
 */
export async function computeAccountCommitmentV2(
  fields: AccountCommitmentV2Fields,
): Promise<Uint8Array> {
  const pubkey = decodeBytes(fields.pubkey, 32);
  const effSlot = parseU64(fields.slot, "slot");
  if (typeof fields.exists !== "boolean") throw new Error("exists must be boolean");
  if (typeof fields.sure !== "boolean") throw new Error("sure must be boolean");
  if (typeof fields.stale !== "boolean") throw new Error("stale must be boolean");

  if (fields.exists) {
    if (fields.accountSlot === undefined || fields.accountSlot === null) {
      throw new Error("accountSlot is required when exists is true");
    }
    if (fields.lamports === undefined) {
      throw new Error("lamports is required when exists is true");
    }
    if (fields.owner === undefined || fields.owner === null) {
      throw new Error("owner is required when exists is true");
    }
    if (typeof fields.executable !== "boolean") {
      throw new Error("executable must be boolean when exists is true");
    }
    if (fields.rentEpoch === undefined) {
      throw new Error("rentEpoch is required when exists is true");
    }
    if (fields.space === undefined) {
      throw new Error("space is required when exists is true");
    }
    if (fields.dataSha256 === undefined || fields.dataSha256 === null) {
      throw new Error("dataSha256 is required when exists is true");
    }

    const accountSlot = parseU64(fields.accountSlot, "accountSlot");
    const lamports = parseU64(fields.lamports, "lamports");
    if (lamports === 0n) {
      throw new Error("lamports must be > 0 when exists is true");
    }
    const owner = decodeBytes(fields.owner, 32);
    const rentEpoch = parseU64(fields.rentEpoch, "rentEpoch");
    const space = parseU64(fields.space, "space");
    const dataSha256 = decodeBytes(fields.dataSha256, 32);

    // 22 + 32 + 8 + 1 + (8 + 8 + 32 + 1 + 8 + 8 + 32) + 1 + 1 = 162 bytes
    const buf = new Uint8Array(162);
    let off = 0;
    buf.set(ACCOUNT_STATE_V2_BYTES, off);
    off += 22;
    buf.set(pubkey, off);
    off += 32;
    writeU64LE(buf, off, effSlot);
    off += 8;
    buf[off++] = 1;
    writeU64LE(buf, off, accountSlot);
    off += 8;
    writeU64LE(buf, off, lamports);
    off += 8;
    buf.set(owner, off);
    off += 32;
    buf[off++] = fields.executable ? 1 : 0;
    writeU64LE(buf, off, rentEpoch);
    off += 8;
    writeU64LE(buf, off, space);
    off += 8;
    buf.set(dataSha256, off);
    off += 32;
    buf[off++] = fields.sure ? 1 : 0;
    buf[off++] = fields.stale ? 1 : 0;
    return sha256(buf);
  }

  // !exists: 22 + 32 + 8 + 1 + 1 + 1 = 65 bytes
  const buf = new Uint8Array(65);
  let off = 0;
  buf.set(ACCOUNT_STATE_V2_BYTES, off);
  off += 22;
  buf.set(pubkey, off);
  off += 32;
  writeU64LE(buf, off, effSlot);
  off += 8;
  buf[off++] = 0;
  buf[off++] = fields.sure ? 1 : 0;
  buf[off++] = fields.stale ? 1 : 0;
  return sha256(buf);
}

/** Canonical structured fields bound into `BLOOD_PROOF_RECEIPT_V2` (`state/pkg/proof/tier2.blood`). */
export interface BloodProofReceiptV2Fields {
  pubkey: BytesInput;
  slot: U64Input;
  accountHash: BytesInput;
  sure: boolean;
  stale: boolean;
  anchorSlot: U64Input;
  anchorBlockId: BytesInput;
  anchorBankHash: BytesInput;
  lastWriteSig?: BytesInput | null;
  timestampMs: U64Input;
}

/**
 * Deterministically serializes `BLOOD_PROOF_RECEIPT_V2` byte-for-byte identical to
 * `state/pkg/proof/tier2.blood::encode_account_receipt_v2`:
 * `"BLOOD_PROOF_RECEIPT_V2" || pubkey(32) || eff_slot(u64 LE) || account_hash(32)`
 * `|| sure(u8) || stale(u8) || anchor_slot(u64 LE) || anchor_block_id(32)`
 * `|| anchor_bank_hash(32) || has_last_write(u8) || [last_write_sig(64) if 1] || ts_ms(u64 LE)`
 */
export function encodeBloodProofReceiptV2(fields: BloodProofReceiptV2Fields): Uint8Array {
  const pubkey = decodeBytes(fields.pubkey, 32);
  const effSlot = parseU64(fields.slot, "slot");
  const accountHash = decodeBytes(fields.accountHash, 32);
  if (typeof fields.sure !== "boolean") throw new Error("sure must be boolean");
  if (typeof fields.stale !== "boolean") throw new Error("stale must be boolean");
  const anchorSlot = parseU64(fields.anchorSlot, "anchorSlot");
  const anchorBlockId = decodeBytes(fields.anchorBlockId, 32);
  const anchorBankHash = decodeBytes(fields.anchorBankHash, 32);
  const lastWriteSig =
    fields.lastWriteSig !== undefined && fields.lastWriteSig !== null
      ? decodeBytes(fields.lastWriteSig, 64)
      : null;
  const timestampMs = parseU64(fields.timestampMs, "timestampMs");

  const out = new Uint8Array(lastWriteSig ? 241 : 177);
  let off = 0;
  out.set(PROOF_RECEIPT_V2_BYTES, off);
  off += 22;
  out.set(pubkey, off);
  off += 32;
  writeU64LE(out, off, effSlot);
  off += 8;
  out.set(accountHash, off);
  off += 32;
  out[off++] = fields.sure ? 1 : 0;
  out[off++] = fields.stale ? 1 : 0;
  writeU64LE(out, off, anchorSlot);
  off += 8;
  out.set(anchorBlockId, off);
  off += 32;
  out.set(anchorBankHash, off);
  off += 32;
  if (lastWriteSig) {
    out[off++] = 1;
    out.set(lastWriteSig, off);
    off += 64;
  } else {
    out[off++] = 0;
  }
  writeU64LE(out, off, timestampMs);
  return out;
}

/**
 * Verifies a Tier-2 non-repudiable Blood Ed25519 receipt signature over either a precomputed
 * 32-byte `SHA-256(BLOOD_PROOF_RECEIPT_V2)` digest (`Uint8Array`) or structured
 * `BloodProofReceiptV2Fields` (which are encoded and SHA-256 hashed before verification).
 */
export async function verifyAttestationReceipt(
  bloodAttestPubkey: BytesInput,
  payloadDigestOrFields: Uint8Array | BloodProofReceiptV2Fields,
  signature64: BytesInput,
): Promise<SignatureVerifyResult> {
  const t0 = nowMs();
  try {
    const pubBytes = decodeBytes(bloodAttestPubkey, 32);
    const sigBytes = decodeBytes(signature64, 64);

    let digestBytes: Uint8Array;
    if (payloadDigestOrFields instanceof Uint8Array) {
      digestBytes = payloadDigestOrFields;
    } else {
      const encoded = encodeBloodProofReceiptV2(payloadDigestOrFields);
      digestBytes = await sha256(encoded);
    }

    const key = await getSubtle().importKey(
      "raw",
      toBufferSource(pubBytes),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    const ok = await getSubtle().verify(
      "Ed25519",
      key,
      toBufferSource(sigBytes),
      toBufferSource(digestBytes),
    );

    return {
      ok,
      elapsedMs: roundMs(nowMs() - t0),
      detail: ok
        ? `Non-repudiable Blood Ed25519 V2 receipt valid (${digestBytes.byteLength}B digest)`
        : "Blood Ed25519 attestation receipt signature invalid",
    };
  } catch (err) {
    return {
      ok: false,
      elapsedMs: roundMs(nowMs() - t0),
      detail: err instanceof Error ? err.message : "Invalid attestation receipt inputs",
    };
  }
}

// ============================================================================
// Unified Fail-Closed Proof Verification (`verifyBloodProof`)
// ============================================================================

export type BloodProofTrustLevel =
  | "trusted_pinned"
  | "untrusted_self_signed"
  | "untrusted_rejected"
  /** Nothing in it is wrong, but it is of a form that does not show what it claims. */
  | "not_proven";

/** The form that block and transaction proofs have, and the one that account receipts have. */
export const BLOCK_PROOF_VERSION = 3;
export const ACCOUNT_PROOF_VERSION = 2;
export const COMPRESSED_PROOF_VERSION = 1;
/** The form that block and transaction proofs had before. It is refused as `not_proven`. */
const OLD_BLOCK_PROOF_VERSION = 2;
/** The detail of a check that ends in `not_proven` begins like this. */
const NOT_PROVEN = "NOT_PROVEN:";

export interface EpochInclusionProof {
  /** Leaf hash inside the epoch validator set Merkle tree. */
  leafHash: BytesInput;
  /** Zero-based leaf position inside the epoch validator set tree. */
  leafIndex: number;
  /** 20-byte-truncated Merkle sibling branch up to `epochValidatorSetRoot`. */
  branch20B: readonly BranchStepInput[];
}

/**
 * What you have asked for. The server chooses which proof it sends, and a valid one of something else is no answer to your
 * question. All that is named here has to be in the proof and the same there, or the proof is refused.
 */
export interface ExpectedAnswer {
  /** The account of an `account` receipt. */
  pubkey?: BytesInput;
  /** How old an `account` receipt may be, in milliseconds by the clock of this computer. */
  maxAgeMs?: number;
  /** The transaction of a `tx` proof. */
  signature?: BytesInput;
  /** The compressed account, by its hash. */
  hash?: BytesInput;
  /** The compressed account, by its address. */
  address?: BytesInput;
  /** The slot of the block, or the one at which an `account` receipt was made. */
  slot?: U64Input;
  blockId?: BytesInput;
  blockhash?: BytesInput;
}

export interface VerifyBloodProofOptions {
  /** What you have asked for. Without it, a valid proof of anything else is valid. */
  expected?: ExpectedAnswer;
  /**
   * Pinned expected Solana leader pubkey(s) or active epoch validator roster
   * authorized to sign Tier-1 `block` / `blockhash` / `transaction` / `tx` FEC seals.
   */
  trustedLeaders?: readonly BytesInput[];
  /**
   * Pinned Blood node Ed25519 attestation pubkey(s) authorized to sign Tier-2
   * `FRAUD_PROVABLE_ATTESTATION` account receipts (e.g. `[BLOOD_MAINNET_ATTESTATION_PUBKEY]`).
   */
  trustedAttestationPubkeys?: readonly BytesInput[];
  /**
   * Optional pinned epoch validator set Merkle root (`epochValidatorSetRoot`).
   */
  trustedEpochValidatorSetRoot?: BytesInput;
  /**
   * Pinned roots of the state tree of a `compressed_account` proof. `readStateTreeRoots` reads them out of the
   * account of the tree. Ask another node for that account than the one that made the proof.
   */
  trustedOnchainRoots?: readonly BytesInput[];
  /**
   * Explicit opt-in for offline test harnesses using self-signed ephemeral keys.
   * Defaults to `false` (fail-closed: proofs signed by unpinned authorities are rejected).
   */
  allowUntrustedSelfSigned?: boolean;
}

/** Authenticated tick shred leaf required on every Tier-1 block & transaction proof. */
export interface BlockShredLeafInput {
  slot: U64Input;
  fecSetIndex: number;
  shredIndexInSet: number;
  blockhashOffset: number;
  shredBytesHex?: string;
  shredBytesBase64?: string;
  shredPayload?: BytesInput;
  shredBranch20B: readonly BranchStepInput[];
  fecRoot: BytesInput;
  fecSeal: BytesInput;
}

/** An FEC set that shreds of a transaction proof belong to, and its way up to the `block_id`. */
export interface EntrySetInput {
  fecIndex: number;
  blockIdBranch: readonly BranchStepInput[];
}

export interface BloodProofReceiptV2Input {
  version: number;
  algorithm: string;
  attestationPubkey: BytesInput;
  payloadHash: BytesInput;
  signature?: BytesInput;
  signature64?: BytesInput;
  timestampMs: U64Input;
}

/** A compressed account of Light. All of it goes into its leaf. */
export interface CompressedAccountInput {
  hash: BytesInput;
  /** Its state tree. Compare it with the trees that you know. */
  tree: BytesInput;
  leafIndex: number;
  owner: BytesInput;
  lamports: U64Input;
  address?: BytesInput | null;
  data?: CompressedDataInput | null;
}

export interface CompressedDataInput {
  discriminatorHex: string;
  /** The program that owns the account has made it of the data. */
  dataHash: BytesInput;
  /** The data themselves (raw, or Base64). Without them only their hash is proven. */
  data?: Uint8Array | string;
}

export interface BloodProofBundle {
  proofVersion?: number;
  tier?: BloodProofTier | string;
  kind: "block" | "blockhash" | "transaction" | "tx" | "account" | "compressed_account";
  /** Of all but a compressed account. Nothing in its proof says at which slot its tree had the root. */
  slot?: U64Input;

  // Tier-1 Block / Tx fields
  blockId?: BytesInput;
  blockhash?: BytesInput;
  lastBlockhash?: BytesInput;
  leaderPubkey?: BytesInput;
  leader?: BytesInput;
  fecRoot?: BytesInput;
  fecIndex?: number;
  fecSeal64?: BytesInput;
  fecSeal?: BytesInput;
  branch20B?: readonly BranchStepInput[];
  blockIdBranch?: readonly BranchStepInput[];
  chainedPrevFecRoot?: BytesInput;
  chainedRoot?: BytesInput;
  shredLeaf?: BlockShredLeafInput;
  /** The last shred of the block (raw bytes, or Base64). It says that no FEC set comes behind its own. */
  lastShred?: Uint8Array | string;
  txSignature?: BytesInput;
  /** The wire bytes of the transaction (raw, or Base64). */
  transaction?: Uint8Array | string;
  /**
   * Whole data shreds (raw, or Base64), one after the other: the one that ends the entry batch before, unless the
   * batch opens the block, and those of the batch up to the last byte of the transaction.
   */
  entryShreds?: readonly (Uint8Array | string)[];
  /** The FEC sets of the `entryShreds`, in the same order. */
  entrySets?: readonly EntrySetInput[];

  // Optional Epoch pinning
  epochValidatorSetRoot?: BytesInput;
  epochInclusionProof?: EpochInclusionProof;

  // Tier-2 Account V2 fields
  pubkey?: BytesInput;
  exists?: boolean;
  lamports?: U64Input;
  owner?: BytesInput | null;
  executable?: boolean;
  rentEpoch?: U64Input;
  space?: U64Input;
  dataSha256?: BytesInput | null;
  accountSlot?: U64Input | null;
  sure?: boolean;
  stale?: boolean;
  accountHash?: BytesInput;
  anchorSlot?: U64Input;
  anchorBlockId?: BytesInput;
  anchorBankHash?: BytesInput;
  lastWriteSig?: BytesInput | null;
  l1BlockAnchor?: Omit<BloodProofBundle, "l1BlockAnchor"> | null;
  receipt?: BloodProofReceiptV2Input;

  // Tier-1 compressed account of Light
  compressedAccount?: CompressedAccountInput;
  /** The nodes beside the way from the leaf up to the root, the lowest first. */
  poseidonProof?: {
    siblings32B: readonly BytesInput[];
    onchainRoot: BytesInput;
  };

  /** Explicitly isolated unsigned decorative / diagnostic metadata (ignored by verifier). */
  unverified?: Record<string, unknown>;
}

export interface VerificationCheck {
  name: string;
  ok: boolean;
  elapsedMs: number;
  detail: string;
  computed?: string;
  expected?: string;
}

/** The transaction as it was read out of the block. */
export interface ProvenTransaction {
  /** Its id in Base58. Compare it with the one that you have asked for. */
  signature: string;
  /** Its wire bytes, for example for `VersionedTransaction.deserialize`. */
  bytes: Uint8Array;
  /** Its entry in the entry batch and its place in this entry, both counted from 1. */
  entry: number;
  place: number;
}

export interface BloodProofVerificationResult {
  valid: boolean;
  tier: BloodProofTier;
  trustLevel: BloodProofTrustLevel;
  checks: VerificationCheck[];
  totalMs: number;
  /** Only on a valid transaction proof. That it is in the block does not say that it succeeded. */
  transaction?: ProvenTransaction;
}

const ALLOWED_BLOCK_KEYS = new Set([
  "proofVersion",
  "tier",
  "kind",
  "slot",
  "leader",
  "leaderPubkey",
  "blockId",
  "lastBlockhash",
  "blockhash",
  "fecIndex",
  "fecRoot",
  "fecSeal",
  "fecSeal64",
  "blockIdBranch",
  "branch20B",
  "shredLeaf",
  "lastShred",
  "chainedPrevFecRoot",
  "chainedRoot",
  "epochValidatorSetRoot",
  "epochInclusionProof",
  "unverified",
]);

const ALLOWED_TX_KEYS = new Set([
  ...ALLOWED_BLOCK_KEYS,
  "txSignature",
  "transaction",
  "entryShreds",
  "entrySets",
]);

/** What a transaction proof of the old form had on top. */
const OLD_TX_KEYS = new Set([...ALLOWED_TX_KEYS, "txShredLeaves"]);

const ALLOWED_ACCOUNT_KEYS = new Set([
  "proofVersion",
  "tier",
  "kind",
  "pubkey",
  "slot",
  "exists",
  "lamports",
  "owner",
  "executable",
  "rentEpoch",
  "space",
  "dataSha256",
  "accountSlot",
  "sure",
  "stale",
  "accountHash",
  "anchorSlot",
  "anchorBlockId",
  "anchorBankHash",
  "lastWriteSig",
  "l1BlockAnchor",
  "receipt",
  "epochValidatorSetRoot",
  "epochInclusionProof",
  "unverified",
]);

const ALLOWED_COMPRESSED_KEYS = new Set([
  "proofVersion",
  "tier",
  "kind",
  "compressedAccount",
  "poseidonProof",
  "unverified",
]);

const ALLOWED_COMPRESSED_ACCOUNT_KEYS = new Set([
  "hash",
  "tree",
  "leafIndex",
  "owner",
  "lamports",
  "address",
  "data",
]);

const ALLOWED_COMPRESSED_DATA_KEYS = new Set(["discriminatorHex", "dataHash", "data"]);

const ALLOWED_POSEIDON_KEYS = new Set(["siblings32B", "onchainRoot"]);

const ALLOWED_SHRED_LEAF_KEYS = new Set([
  "slot",
  "fecSetIndex",
  "shredIndexInSet",
  "blockhashOffset",
  "shredBytesHex",
  "shredBytesBase64",
  "shredPayload",
  "shredBranch20B",
  "fecRoot",
  "fecSeal",
]);

const ALLOWED_ENTRY_SET_KEYS = new Set(["fecIndex", "blockIdBranch"]);

const ALLOWED_RECEIPT_V2_KEYS = new Set([
  "version",
  "algorithm",
  "attestationPubkey",
  "payloadHash",
  "signature",
  "signature64",
  "timestampMs",
]);

function parsePinnedKeyList(
  entries: readonly BytesInput[] | undefined,
  expectedLength: number,
): { provided: boolean; keys: Uint8Array[]; error: string | null } {
  if (!entries || entries.length === 0) {
    return { provided: false, keys: [], error: null };
  }
  const keys: Uint8Array[] = [];
  for (let i = 0; i < entries.length; i += 1) {
    try {
      keys.push(decodeBytes(entries[i], expectedLength));
    } catch (err) {
      return {
        provided: true,
        keys: [],
        error: err instanceof Error ? err.message : `Invalid pinned key at index ${i}`,
      };
    }
  }
  return { provided: true, keys, error: null };
}

const inBase58 = (length: number) => (value: unknown) => encodeBase58(decodeBytes(value as BytesInput, length));

/** What `expected` can name: where it stands in a proof, and how it is read. The other checks bind each of these fields. */
const EXPECTED = new Map<string, { of: (proof: BloodProofBundle) => unknown; read: (value: unknown) => string }>([
  ["pubkey", { of: (proof) => proof.pubkey, read: inBase58(32) }],
  ["signature", { of: (proof) => proof.txSignature, read: inBase58(64) }],
  ["hash", { of: (proof) => proof.compressedAccount?.hash, read: inBase58(32) }],
  ["address", { of: (proof) => proof.compressedAccount?.address, read: inBase58(32) }],
  ["slot", { of: (proof) => proof.slot, read: (value) => String(parseU64(value, "slot")) }],
  ["blockId", { of: (proof) => proof.blockId, read: inBase58(32) }],
  ["blockhash", { of: (proof) => proof.lastBlockhash ?? proof.blockhash, read: inBase58(32) }],
]);

/** Compares one thing that somebody has asked for with what the proof is about. */
function compareExpected(proof: BloodProofBundle, what: string, wanted: unknown): VerificationCheck {
  const started = nowMs();
  const answer = (ok: boolean, detail: string, values: Pick<VerificationCheck, "computed" | "expected"> = {}) => ({
    name: `expected_${what}`,
    ok,
    elapsedMs: roundMs(nowMs() - started),
    detail: ok ? detail : `NOT_THE_ANSWER: ${detail}`,
    ...values,
  });
  try {
    if (wanted === undefined || wanted === null) throw new Error(`options.expected.${what} is empty`);
    if (what === "maxAgeMs") {
      if (typeof wanted !== "number" || !(wanted >= 0)) throw new Error("options.expected.maxAgeMs has to be a number of milliseconds");
      if (!proof.receipt) throw new Error(`This ${proof.kind} proof does not say when it was made`);
      const age = Date.now() - Number(parseU64(proof.receipt.timestampMs, "receipt.timestampMs"));
      const detail = `The receipt is ${age} ms old by the clock of this computer, ${wanted} are allowed`;
      return answer(Math.abs(age) <= wanted, detail, { computed: String(age), expected: String(wanted) });
    }
    const known = EXPECTED.get(what);
    if (!known) throw new Error(`options.expected.${what} is nothing that a proof can be compared with`);
    const found = known.of(proof);
    if (found === undefined || found === null) throw new Error(`This ${proof.kind} proof has no ${what}`);
    const [computed, expected] = [known.read(found), known.read(wanted)];
    const ok = computed === expected;
    return answer(ok, `This is${ok ? "" : " not"} the ${what} that you have asked for`, { computed, expected });
  } catch (err) {
    return answer(false, err instanceof Error ? err.message : "It cannot be compared");
  }
}

function resolveAliasedBytes(
  primary: BytesInput | undefined,
  alias: BytesInput | undefined,
  expectedLen: number,
  name: string,
): Uint8Array {
  let a: Uint8Array | null = null;
  let b: Uint8Array | null = null;
  if (primary !== undefined) a = decodeBytes(primary, expectedLen);
  if (alias !== undefined) b = decodeBytes(alias, expectedLen);
  if (a !== null && b !== null && !constantTimeEqual(a, b)) {
    throw new Error(`Conflicting alias values for ${name}.`);
  }
  const out = a ?? b;
  if (!out) {
    throw new Error(`Missing required field ${name}.`);
  }
  return out;
}

// ============================================================================
// A Transaction at Its Place in a Block
// ============================================================================

/** What a transaction proof builds on: the parts of the block proof that have been checked before. */
interface ProvenBlock {
  slot: bigint;
  leader: Uint8Array;
  blockId: Uint8Array;
  /** The shred with the closing tick. No FEC set of the block comes behind its own. */
  tick: WholeDataShred;
}

function decodePayload(input: Uint8Array | string | undefined, label: string): Uint8Array {
  if (input instanceof Uint8Array) return input;
  if (typeof input !== "string") throw new Error(`Missing ${label}.`);
  return decodeBase64(input);
}

/**
 * Follows a transaction proof from the start of an entry batch to the transaction: the shreds in between, one after
 * the other, each sealed by the leader; the counted entries in them; the transaction that the entries lead to, byte
 * for byte the one that the proof shows; the signatures of its signers. That its 64-byte id stands somewhere in a
 * shred is not enough, anybody can write 64 bytes into a memo.
 *
 * Pushes one check for every step and stops at the first one that fails.
 */
async function verifyTransactionInBlock(
  proof: BloodProofBundle,
  block: ProvenBlock,
  checks: VerificationCheck[],
): Promise<ProvenTransaction | null> {
  let name = "entry_shreds";
  let started = nowMs();
  const pass = (detail: string, values: Pick<VerificationCheck, "computed" | "expected">): void => {
    checks.push({ name, ok: true, elapsedMs: roundMs(nowMs() - started), detail, ...values });
    started = nowMs();
  };
  try {
    if (proof.txSignature === undefined) throw new Error("Missing txSignature on a transaction proof.");
    const id = decodeBytes(proof.txSignature, 64);
    const shown = decodePayload(proof.transaction, "transaction");
    if (!Array.isArray(proof.entryShreds) || proof.entryShreds.length === 0) {
      throw new Error("MISSING_ENTRY_SHREDS: a transaction proof needs the shreds from the start of its entry batch on.");
    }
    if (proof.entryShreds.length > MAX_DATA_SHREDS) throw new Error("More entryShreds than a block can have.");
    const shreds = await Promise.all(
      proof.entryShreds.map((raw, i) => readWholeDataShred(decodePayload(raw, `entryShreds[${i}]`))),
    );

    // One shred of each FEC set, in the order of the block.
    const sets: WholeDataShred[] = [];
    for (let i = 0; i < shreds.length; i += 1) {
      const shred = shreds[i];
      if (shred.slot !== block.slot) {
        throw new Error(`Shred #${shred.shredIndex} belongs to slot ${shred.slot}, not to ${block.slot}.`);
      }
      if (i > 0 && shred.shredIndex !== shreds[i - 1].shredIndex + 1) {
        throw new Error(`Shred #${shred.shredIndex} does not follow shred #${shreds[i - 1].shredIndex}.`);
      }
      const set = sets.at(-1);
      if (set?.fecIndex === shred.fecIndex) {
        if (
          !constantTimeEqual(shred.fecRoot, set.fecRoot) ||
          !constantTimeEqual(shred.headerSeal, set.headerSeal)
        ) {
          throw new Error(`The shreds of FEC set ${set.fecIndex} do not lead to one sealed root.`);
        }
        continue;
      }
      if (set && !constantTimeEqual(shred.chainedRoot, set.fecRoot)) {
        throw new Error(`FEC set ${shred.fecIndex} is not chained to set ${set.fecIndex} before it.`);
      }
      const seal = await verifyLeaderFecSeal(block.leader, shred.fecRoot, shred.headerSeal);
      if (!seal.ok) throw new Error(`FEC set ${shred.fecIndex}: ${seal.detail}.`);
      sets.push(shred);
    }
    const lastShred = shreds[shreds.length - 1];
    if (lastShred.fecIndex >= block.tick.fecIndex) {
      throw new Error(`FEC set ${lastShred.fecIndex} does not come before the last one of the block.`);
    }
    pass(
      `${shreds.length} shreds follow one another, each leads to the root of its FEC set that the leader has sealed (${sets.length} set(s))`,
      { computed: `#${shreds[0].shredIndex}..#${lastShred.shredIndex}` },
    );

    name = "entry_sets_in_block";
    if (!Array.isArray(proof.entrySets) || proof.entrySets.length !== sets.length) {
      throw new Error(`entrySets has to name the ${sets.length} FEC set(s) of the entryShreds.`);
    }
    const levels = blockIdTreeLevels(block.tick.fecIndex + 1);
    for (let i = 0; i < sets.length; i += 1) {
      const entrySet: EntrySetInput | null = proof.entrySets[i];
      if (typeof entrySet !== "object" || entrySet === null) throw new Error(`entrySets[${i}] must be an object.`);
      const unknown = findUnknownKeys({ ...entrySet }, ALLOWED_ENTRY_SET_KEYS);
      if (unknown.length > 0) {
        throw new Error(`UNKNOWN_UNSIGNED_FIELD: entrySets[${i}] has unknown key(s): ${unknown.join(", ")}`);
      }
      const { fecIndex, blockIdBranch } = entrySet;
      if (fecIndex !== sets[i].fecIndex || !Array.isArray(blockIdBranch) || blockIdBranch.length !== levels) {
        throw new Error(`entrySets[${i}] is not the branch of FEC set ${sets[i].fecIndex} in the block_id tree.`);
      }
      const branch = await verifyBlockIdBranch(sets[i].fecRoot, fecIndex, blockIdBranch, block.blockId);
      if (!branch.ok) throw new Error(`FEC set ${fecIndex}: ${branch.detail}.`);
    }
    pass(`FEC set(s) ${sets.map((set) => set.fecIndex).join(", ")} lead to the block_id`, {
      computed: encodeBase58(block.blockId),
      expected: encodeBase58(block.blockId),
    });

    // A batch begins with the block, or behind the shred that ends the batch before.
    name = "entry_batch_start";
    const opensBlock = shreds[0].shredIndex === 0;
    if (!opensBlock && (shreds[0].flags & SHRED_ENDS_BATCH) === 0) {
      throw new Error(
        `BATCH_START_NOT_SHOWN: shred #${shreds[0].shredIndex} does not end an entry batch, so the entries do not have to begin behind it.`,
      );
    }
    const batchShreds = opensBlock ? shreds : shreds.slice(1);
    const early = batchShreds.slice(0, -1).find((shred) => (shred.flags & SHRED_ENDS_BATCH) !== 0);
    if (batchShreds.length === 0 || early) {
      throw new Error(
        early
          ? `The entry batch ends in shred #${early.shredIndex}, the proof goes on behind it.`
          : "No shred of the entry batch is shown.",
      );
    }
    pass(
      opensBlock
        ? "The entry batch is the first one of the block"
        : `Shred #${shreds[0].shredIndex} ends the entry batch before, so this one begins in shred #${batchShreds[0].shredIndex}`,
      { computed: `#${batchShreds[0].shredIndex}` },
    );

    name = "transaction_in_entries";
    const batch = concatBytes(...batchShreds.map((shred) => shred.dataPayload));
    const found = findInEntryBatch(batch, id);
    if (found === null) {
      throw new Error("NOT_IN_ENTRIES: none of the transactions of this entry batch has this signature as its id.");
    }
    const { transaction } = found;
    if (!constantTimeEqual(transaction.bytes, shown)) {
      throw new Error("The transaction that the proof shows is not the one that stands in the block.");
    }
    if (found.end <= batch.byteLength - batchShreds[batchShreds.length - 1].dataPayload.byteLength) {
      throw new Error("The proof shows shreds behind the end of the transaction.");
    }
    pass(
      `The entries lead to it: transaction ${found.place} of entry ${found.entry} of the batch, ${shown.byteLength} bytes, exactly those that the proof shows`,
      { computed: encodeBase58(transaction.signatures[0]), expected: encodeBase58(id) },
    );

    name = "transaction_signatures";
    for (let i = 0; i < transaction.signers.length; i += 1) {
      if (!(await isEd25519Signature(transaction.signers[i], transaction.message, transaction.signatures[i]))) {
        throw new Error(`Signature ${i + 1} is not that of ${encodeBase58(transaction.signers[i])} over this message.`);
      }
    }
    pass(`All ${transaction.signers.length} signature(s) are those of its signers over this very message`, {
      computed: encodeBase58(transaction.signers[0]),
    });
    return { signature: encodeBase58(id), bytes: transaction.bytes.slice(), entry: found.entry, place: found.place };
  } catch (err) {
    checks.push({
      name,
      ok: false,
      elapsedMs: roundMs(nowMs() - started),
      detail: err instanceof Error ? err.message : "Invalid transaction proof",
    });
    return null;
  }
}

// ============================================================================
// Compressed Accounts of Light
// ============================================================================

/** The order of BN254. Poseidon counts with the numbers below it. */
const FIELD_ORDER = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;
const FULL_ROUNDS = 8;
/** By the number of inputs, from one on. */
const PARTIAL_ROUNDS = [56, 57, 56, 60, 60, 63, 64];

interface PoseidonConstants {
  rounds: bigint[];
  matrix: bigint[][];
}

const POSEIDON_CONSTANTS = new Map<number, PoseidonConstants>();

function invertInField(value: bigint): bigint {
  let [rest, next] = [FIELD_ORDER, value];
  let [factor, nextFactor] = [0n, 1n];
  while (next > 0n) {
    const times = rest / next;
    [rest, next] = [next, rest - times * next];
    [factor, nextFactor] = [nextFactor, factor - times * nextFactor];
  }
  return factor < 0n ? factor + FIELD_ORDER : factor;
}

/**
 * Draws the constants for one width out of the stream of bits that Poseidon prescribes, so that nobody can have chosen
 * them, and no table has to be believed.
 */
function drawPoseidonConstants(width: number): PoseidonConstants {
  const partial = PARTIAL_ROUNDS[width - 2];
  const bits: number[] = [];
  for (const [value, count] of [[1, 2], [0, 4], [254, 12], [width, 12], [FULL_ROUNDS, 10], [partial, 10]]) {
    for (let i = count - 1; i >= 0; i -= 1) bits.push((value >>> i) & 1);
  }
  while (bits.length < 80) bits.push(1);
  let oldest = 0;
  const at = (n: number): number => bits[(oldest + n) % 80];
  const nextBit = (): number => {
    const bit = at(0) ^ at(13) ^ at(23) ^ at(38) ^ at(51) ^ at(62);
    bits[oldest] = bit;
    oldest = (oldest + 1) % 80;
    return bit;
  };
  for (let i = 0; i < 160; i += 1) nextBit();
  // 254 bits, of which each came behind a one.
  const nextNumber = (): bigint => {
    let text = "0b";
    while (text.length < 256) {
      const counts = nextBit();
      const bit = nextBit();
      if (counts === 1) text += bit;
    }
    return BigInt(text);
  };
  const rounds: bigint[] = [];
  while (rounds.length < (FULL_ROUNDS + partial) * width) {
    const number = nextNumber();
    if (number < FIELD_ORDER) rounds.push(number);
  }
  const side = (): bigint[] => Array.from({ length: width }, () => nextNumber() % FIELD_ORDER);
  const rows = side();
  const columns = side();
  return {
    rounds,
    matrix: rows.map((row) => columns.map((column) => invertInField((row + column) % FIELD_ORDER))),
  };
}

function fifthPower(x: bigint): bigint {
  const square = (x * x) % FIELD_ORDER;
  return (((square * square) % FIELD_ORDER) * x) % FIELD_ORDER;
}

/** Poseidon over BN254 as Solana and Light have it, for one to seven inputs of 32 bytes. */
export function poseidonHash(...inputs: readonly Uint8Array[]): Uint8Array {
  const width = inputs.length + 1;
  const partial = PARTIAL_ROUNDS[width - 2];
  if (partial === undefined) throw new Error(`Poseidon takes one to seven inputs, not ${inputs.length}.`);
  let constants = POSEIDON_CONSTANTS.get(width);
  if (!constants) {
    constants = drawPoseidonConstants(width);
    POSEIDON_CONSTANTS.set(width, constants);
  }
  const { rounds, matrix } = constants;
  let state = [0n];
  for (const input of inputs) {
    const number = input.byteLength === 32 ? BigInt(`0x${encodeHex(input)}`) : FIELD_ORDER;
    if (number >= FIELD_ORDER) throw new Error("An input of Poseidon is not a number of the BN254 field.");
    state.push(number);
  }
  for (let round = 0; round < FULL_ROUNDS + partial; round += 1) {
    const isFull = round < FULL_ROUNDS / 2 || round >= FULL_ROUNDS / 2 + partial;
    const mixed = state.map((x, i) => {
      const sum = (x + rounds[round * width + i]) % FIELD_ORDER;
      return isFull || i === 0 ? fifthPower(sum) : sum;
    });
    state = matrix.map((row) => row.reduce((sum, factor, i) => sum + factor * mixed[i], 0n) % FIELD_ORDER);
  }
  return decodeHex(state[0].toString(16).padStart(64, "0"));
}

const KECCAK_ROUNDS = [
  0x1n, 0x8082n, 0x800000000000808an, 0x8000000080008000n, 0x808bn, 0x80000001n, 0x8000000080008081n,
  0x8000000000008009n, 0x8an, 0x88n, 0x80008009n, 0x8000000an, 0x8000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n, 0x800an, 0x800000008000000an, 0x8000000080008081n,
  0x8000000000008080n, 0x80000001n, 0x8000000080008008n,
];
const KECCAK_LANES = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];
const KECCAK_TURNS = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const KECCAK_BLOCK = 136;

function mixKeccak(lanes: bigint[]): void {
  const turn = (lane: bigint, by: number): bigint => ((lane << BigInt(by)) | (lane >> BigInt(64 - by))) & MAX_U64;
  for (const constant of KECCAK_ROUNDS) {
    const columns = [0, 1, 2, 3, 4].map((x) => lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20]);
    for (let i = 0; i < 25; i += 1) lanes[i] ^= columns[(i + 4) % 5] ^ turn(columns[(i + 1) % 5], 1);
    let moved = lanes[1];
    for (let i = 0; i < 24; i += 1) {
      const lane = KECCAK_LANES[i];
      [lanes[lane], moved] = [turn(moved, KECCAK_TURNS[i]), lanes[lane]];
    }
    for (let y = 0; y < 25; y += 5) {
      const row = lanes.slice(y, y + 5);
      for (let x = 0; x < 5; x += 1) lanes[y + x] = row[x] ^ (~row[(x + 1) % 5] & MAX_U64 & row[(x + 2) % 5]);
    }
    lanes[0] ^= constant;
  }
}

/** Keccak-256. WebCrypto does not have it. */
export function keccak256(data: Uint8Array): Uint8Array {
  const padded = new Uint8Array((Math.floor(data.byteLength / KECCAK_BLOCK) + 1) * KECCAK_BLOCK);
  padded.set(data);
  padded[data.byteLength] ^= 0x01;
  padded[padded.byteLength - 1] ^= 0x80;
  const lanes = new Array<bigint>(25).fill(0n);
  for (let block = 0; block < padded.byteLength; block += KECCAK_BLOCK) {
    for (let i = 0; i < KECCAK_BLOCK / 8; i += 1) lanes[i] ^= readU64LE(padded, block + 8 * i);
    mixKeccak(lanes);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i += 1) writeU64LE(out, 8 * i, lanes[i]);
  return out;
}

/** A key as a number of the field. */
function keyInField(key: Uint8Array): Uint8Array {
  const hash = keccak256(concatBytes(key, Uint8Array.of(255)));
  hash[0] = 0;
  return hash;
}

/**
 * The hash of a compressed account, as it stands in its leaf. In a tree that is filled in batches (one that has a
 * queue) the numbers are written the other way round.
 */
export function computeCompressedAccountHash(
  account: Omit<CompressedAccountInput, "hash">,
  isFilledInBatches = false,
): Uint8Array {
  const leafIndex = new Uint8Array(32);
  writeU32LE(leafIndex, 28, account.leafIndex);
  if (isFilledInBatches) leafIndex.subarray(28).reverse();
  const inputs = [
    keyInField(decodeBytes(account.owner, 32)),
    leafIndex,
    keyInField(decodeBytes(account.tree, 32)),
  ];
  const lamports = parseU64(account.lamports, "lamports");
  if (lamports > 0n) {
    const number = new Uint8Array(32);
    number[23] = 1;
    writeU64LE(number, 24, lamports);
    if (isFilledInBatches) number.subarray(24).reverse();
    inputs.push(number);
  }
  if (account.address) inputs.push(decodeBytes(account.address, 32));
  if (account.data) {
    const discriminator = new Uint8Array(32);
    discriminator[23] = 2;
    discriminator.set(decodeBytes(account.data.discriminatorHex, 8), 24);
    inputs.push(discriminator, decodeBytes(account.data.dataHash, 32));
  }
  return poseidonHash(...inputs);
}

/** Mint, owner, amount, and three flags: a delegate, frozen, and more behind them. */
const COMPRESSED_TOKEN_LEN = 75;

/** Whether the data give this hash: by SHA-256 without its first byte, or as the token program of Light hashes them. */
async function isHashOfData(data: Uint8Array, hash: Uint8Array): Promise<boolean> {
  const digest = Uint8Array.from(await sha256(data));
  digest[0] = 0;
  if (constantTimeEqual(digest, hash)) return true;
  // With one of the flags set it hashes more than this.
  if (data.byteLength !== COMPRESSED_TOKEN_LEN || !isAllZero(data.subarray(72))) return false;
  const amount = new Uint8Array(32);
  amount.set(data.subarray(64, 72), 24);
  const token = poseidonHash(keyInField(data.subarray(0, 32)), keyInField(data.subarray(32, 64)), amount);
  return constantTimeEqual(token, hash);
}

/**
 * The roots that a state tree of Light has and had, the newest first, out of the account of the tree as `getAccountInfo`
 * tells it (raw data, or Base64). Throws if it is not one of Light's own trees.
 */
export function readStateTreeRoots(account: { owner: BytesInput; data: Uint8Array | string }): Uint8Array[] {
  const data = decodePayload(account.data, "data");
  if (
    encodeBase58(decodeBytes(account.owner, 32)) !== LIGHT_COMPRESSION_PROGRAM_ID ||
    encodeHex(data.subarray(0, 8)) !== LIGHT_STATE_TREE_DISCRIMINATOR ||
    encodeBase58(data.subarray(8, 40)) !== LIGHT_TREE_AUTHORITY
  ) {
    throw new Error("This account is not a state tree of Light.");
  }
  const number = (at: number): number => {
    if (at + 8 > data.byteLength) throw new Error("The account of the tree is cut off.");
    return Number(readU64LE(data, at));
  };
  const height = number(224);
  const changes = number(304);
  const [size, count, , newest] = [336, 344, 352, 360].map(number);
  // Behind the head stand one node for each level and the last changes: a node for each level and the leaf index.
  const first = 384 + 32 * height + changes * (Math.ceil((33 * height) / 8) * 8 + 8);
  if (!(first + 32 * size <= data.byteLength) || count > size || newest >= size) {
    throw new Error("The account of the tree is cut off.");
  }
  return Array.from({ length: count }, (_, back) => {
    const at = first + 32 * ((newest + size - back) % size);
    return data.slice(at, at + 32);
  });
}

/**
 * Follows a compressed account from its data to their hash, from all that it holds to its leaf, and from there to the
 * root of its tree. Returns the root.
 *
 * Pushes one check for every step and stops at the first one that fails.
 */
async function verifyCompressedAccount(
  proof: BloodProofBundle,
  checks: VerificationCheck[],
): Promise<Uint8Array | null> {
  let name = "compressed_account_data";
  let started = nowMs();
  const pass = (detail: string, values: Pick<VerificationCheck, "computed" | "expected"> = {}): void => {
    checks.push({ name, ok: true, elapsedMs: roundMs(nowMs() - started), detail, ...values });
    started = nowMs();
  };
  try {
    const { compressedAccount: account, poseidonProof: way } = proof;
    if (typeof account !== "object" || account === null) throw new Error("Missing compressedAccount.");
    if (typeof way !== "object" || way === null) throw new Error("Missing poseidonProof.");
    const unknown = [
      ...findUnknownKeys({ ...account }, ALLOWED_COMPRESSED_ACCOUNT_KEYS),
      ...findUnknownKeys({ ...account.data }, ALLOWED_COMPRESSED_DATA_KEYS),
      ...findUnknownKeys({ ...way }, ALLOWED_POSEIDON_KEYS),
    ];
    if (unknown.length > 0) {
      throw new Error(`UNKNOWN_UNSIGNED_FIELD: compressedAccount or poseidonProof has unknown key(s): ${unknown.join(", ")}`);
    }
    if (account.data?.data !== undefined) {
      const data = decodePayload(account.data.data, "compressedAccount.data.data");
      if (!(await isHashOfData(data, decodeBytes(account.data.dataHash, 32)))) {
        throw new Error(
          `${NOT_PROVEN} the ${data.byteLength} bytes of data do not give their hash, neither by SHA-256 nor as a compressed token. Its program may hash them in a way of its own: without data.data the rest can be proven.`,
        );
      }
      pass(`The ${data.byteLength} bytes of data give their hash`);
    } else if (account.data) {
      pass("The data are not shown, so only their hash is proven");
    }

    name = "compressed_account_leaf";
    const leaf = computeCompressedAccountHash(account);
    const hash = decodeBytes(account.hash, 32);
    if (!constantTimeEqual(leaf, hash)) throw new Error("What the account holds does not give its hash.");
    pass("Owner, lamports, address, data, tree and leaf index give the hash of the account", {
      computed: encodeBase58(leaf),
      expected: encodeBase58(hash),
    });

    name = "poseidon_state_root";
    const { siblings32B, onchainRoot } = way;
    if (!Array.isArray(siblings32B) || siblings32B.length === 0 || siblings32B.length > 32) {
      throw new Error("siblings32B has to be the list of the nodes beside the way.");
    }
    let node = leaf;
    let place = account.leafIndex;
    for (const sibling of siblings32B) {
      const beside = decodeBytes(sibling, 32);
      node = place % 2 === 0 ? poseidonHash(node, beside) : poseidonHash(beside, node);
      place = Math.floor(place / 2);
    }
    if (place !== 0) throw new Error(`A tree of ${siblings32B.length} levels has no leaf ${account.leafIndex}.`);
    const root = decodeBytes(onchainRoot, 32);
    if (!constantTimeEqual(node, root)) throw new Error("The way from the leaf does not lead to onchainRoot.");
    pass(`${siblings32B.length} nodes lead from leaf ${account.leafIndex} to the root`, {
      computed: encodeBase58(node),
      expected: encodeBase58(root),
    });
    return node;
  } catch (err) {
    checks.push({
      name,
      ok: false,
      elapsedMs: roundMs(nowMs() - started),
      detail: err instanceof Error ? err.message : "Invalid proof of a compressed account",
    });
    return null;
  }
}

/**
 * Verifies a full Blood proof bundle (Tier-1 L1 block/tx proof with mandatory authenticated
 * Solana shreds, Tier-1 compressed account of Light with its way to a pinned root, or Tier-2
 * Account Proof V2 with full `BLOOD_ACCOUNT_STATE_V2` & `BLOOD_PROOF_RECEIPT_V2` reconstruction)
 * using strictly WebCrypto SHA-256 + Ed25519, and for compressed accounts Poseidon and Keccak-256.
 *
 * Fail-closed by default:
 * - Every top-level field outside `unverified` MUST be cryptographically bound; any unknown or
 *   mismatched field causes `valid: false`.
 * - Signers inside a proof are UNTRUSTED unless pinned via `options.trustedLeaders` and/or
 *   `options.trustedAttestationPubkeys` (or explicit `allowUntrustedSelfSigned: true` for tests).
 * - A block or transaction proof of version 2 is refused with `trustLevel: "not_proven"`, and so is a
 *   receipt whose only fault is that its anchor is one.
 * - With `options.expected` a proof of anything but what you have asked for is refused (`NOT_THE_ANSWER`).
 */
export async function verifyBloodProof(
  proof: BloodProofBundle,
  options?: VerifyBloodProofOptions,
): Promise<BloodProofVerificationResult> {
  const startTotal = nowMs();
  const checks: VerificationCheck[] = [];

  const allowUntrustedSelfSigned = options?.allowUntrustedSelfSigned === true;
  let pinnedAuthorityMatches = 0;
  let selfSignedOptIns = 0;
  let authorityRejected = false;
  let signatureFailed = false;
  let transaction: ProvenTransaction | null = null;

  if (typeof proof !== "object" || proof === null || Array.isArray(proof)) {
    return {
      valid: false,
      tier: PROOF_TIERS.L1_CRYPTOGRAPHIC_PROOF,
      trustLevel: "untrusted_rejected",
      checks: [
        {
          name: "proof_structure",
          ok: false,
          elapsedMs: roundMs(nowMs() - startTotal),
          detail: "Proof bundle must be a non-null object",
        },
      ],
      totalMs: roundMs(nowMs() - startTotal),
    };
  }

  const isBlockKind = proof.kind === "block" || proof.kind === "blockhash";
  const isTxKind = proof.kind === "tx" || proof.kind === "transaction";
  const isTier1BlockOrTx = isBlockKind || isTxKind;
  const isAccountKind = proof.kind === "account";
  const isCompressedKind = proof.kind === "compressed_account";

  const tier: BloodProofTier = isAccountKind
    ? PROOF_TIERS.FRAUD_PROVABLE_ATTESTATION
    : isCompressedKind
      ? PROOF_TIERS.L1_POSEIDON_MERKLE_PROOF
      : PROOF_TIERS.L1_CRYPTOGRAPHIC_PROOF;

  if (!isTier1BlockOrTx && !isAccountKind && !isCompressedKind) {
    return {
      valid: false,
      tier,
      trustLevel: "untrusted_rejected",
      checks: [
        {
          name: "proof_structure",
          ok: false,
          elapsedMs: roundMs(nowMs() - startTotal),
          detail: `Unsupported proof kind "${String((proof as { kind?: unknown }).kind)}"`,
        },
      ],
      totalMs: roundMs(nowMs() - startTotal),
    };
  }

  // 0. Strict top-level field binding check (every field outside `unverified` MUST be bound!)
  const isOldForm = isTier1BlockOrTx && proof.proofVersion === OLD_BLOCK_PROOF_VERSION;
  const allowedKeys = isAccountKind
    ? ALLOWED_ACCOUNT_KEYS
    : isTxKind
      ? isOldForm
        ? OLD_TX_KEYS
        : ALLOWED_TX_KEYS
      : isBlockKind
        ? ALLOWED_BLOCK_KEYS
        : ALLOWED_COMPRESSED_KEYS;
  const unknownTop = findUnknownKeys(proof as unknown as Record<string, unknown>, allowedKeys);
  if (unknownTop.length > 0) {
    checks.push({
      name: "strict_field_binding",
      ok: false,
      elapsedMs: 0,
      detail: `UNKNOWN_UNSIGNED_FIELD: Top-level field(s) [${unknownTop.join(", ")}] are not cryptographically bound (isolate decorative metadata inside "unverified")`,
    });
  }

  // The old form ends here: whatever is in it does not show what it claims
  if (isOldForm) {
    checks.push({
      name: "proof_form",
      ok: false,
      elapsedMs: roundMs(nowMs() - startTotal),
      detail: isTxKind
        ? `${NOT_PROVEN} a transaction proof of version 2 shows only that the 64 bytes of the signature stand somewhere in a shred, and anybody can write them into a memo. Version ${BLOCK_PROOF_VERSION} follows the entries up to the transaction.`
        : `${NOT_PROVEN} a block proof of version 2 does not show that its blockhash comes from the end of the block. Version ${BLOCK_PROOF_VERSION} does.`,
      computed: String(BLOCK_PROOF_VERSION),
      expected: String(proof.proofVersion),
    });
    return {
      valid: false,
      tier,
      trustLevel: unknownTop.length > 0 ? "untrusted_rejected" : "not_proven",
      checks,
      totalMs: roundMs(nowMs() - startTotal),
    };
  }

  // Validate `tier` when present, and require the `proofVersion` of the kind
  if (proof.tier !== undefined && proof.tier !== tier) {
    checks.push({
      name: "strict_field_binding",
      ok: false,
      elapsedMs: 0,
      detail: `Claimed tier "${String(proof.tier)}" does not match expected tier "${tier}" for kind "${proof.kind}"`,
      computed: tier,
      expected: String(proof.tier),
    });
  }
  const proofVersion = isAccountKind
    ? ACCOUNT_PROOF_VERSION
    : isCompressedKind
      ? COMPRESSED_PROOF_VERSION
      : BLOCK_PROOF_VERSION;
  if (proof.proofVersion !== proofVersion) {
    checks.push({
      name: "strict_field_binding",
      ok: false,
      elapsedMs: 0,
      detail: `Expected proofVersion ${proofVersion}, received ${String(proof.proofVersion)}`,
      computed: String(proofVersion),
      expected: String(proof.proofVersion),
    });
  }

  // Parse top-level `slot`, which a compressed account does not have
  let proofSlot: bigint | null = null;
  try {
    if (!isCompressedKind) proofSlot = parseU64(proof.slot, "slot");
  } catch (err) {
    checks.push({
      name: "proof_structure",
      ok: false,
      elapsedMs: 0,
      detail: err instanceof Error ? err.message : "Invalid slot",
    });
  }

  // ==========================================================================
  // PATH A: Tier-1 Block & Transaction Proofs (Mandatory Authenticated Shreds)
  // ==========================================================================
  if (isTier1BlockOrTx) {
    let leaderBytes: Uint8Array | null = null;
    let blockIdBytes: Uint8Array | null = null;
    let blockhashBytes: Uint8Array | null = null;
    let fecRootBytes: Uint8Array | null = null;
    let fecSealBytes: Uint8Array | null = null;
    let branchInput: readonly BranchStepInput[] | null = null;

    try {
      leaderBytes = resolveAliasedBytes(proof.leader, proof.leaderPubkey, 32, "leader");
      blockIdBytes = decodeBytes(proof.blockId as BytesInput, 32);
      blockhashBytes = resolveAliasedBytes(proof.lastBlockhash, proof.blockhash, 32, "blockhash");
      fecRootBytes = decodeBytes(proof.fecRoot as BytesInput, 32);
      fecSealBytes = resolveAliasedBytes(proof.fecSeal, proof.fecSeal64, 64, "fecSeal");
      if (proof.blockIdBranch !== undefined && proof.branch20B !== undefined) {
        if (proof.blockIdBranch.length !== proof.branch20B.length) {
          throw new Error("Conflicting blockIdBranch and branch20B lengths.");
        }
      }
      branchInput = proof.blockIdBranch ?? proof.branch20B ?? null;
      if (!Array.isArray(branchInput)) {
        throw new Error("Missing blockIdBranch / branch20B array.");
      }
      if (typeof proof.fecIndex !== "number" || !Number.isSafeInteger(proof.fecIndex) || proof.fecIndex < 0) {
        throw new Error("Missing or invalid fecIndex.");
      }
    } catch (err) {
      checks.push({
        name: "proof_structure",
        ok: false,
        elapsedMs: 0,
        detail: err instanceof Error ? err.message : "Missing required Tier-1 proof fields",
      });
    }

    // 1. Mandatory `shredLeaf` verification (NEVER silently skip!)
    let tick: WholeDataShred | null = null;
    const tLeaf = nowMs();
    if (!proof.shredLeaf || typeof proof.shredLeaf !== "object") {
      checks.push({
        name: "shred_leaf_commitment",
        ok: false,
        elapsedMs: roundMs(nowMs() - tLeaf),
        detail: "MISSING_SHRED_LEAF: Tier-1 block/tx proofs require an authenticated Solana tick shredLeaf",
      });
    } else {
      const unknownLeafKeys = findUnknownKeys(
        proof.shredLeaf as unknown as Record<string, unknown>,
        ALLOWED_SHRED_LEAF_KEYS,
      );
      if (unknownLeafKeys.length > 0) {
        checks.push({
          name: "strict_field_binding",
          ok: false,
          elapsedMs: 0,
          detail: `UNKNOWN_UNSIGNED_FIELD: shredLeaf contains unknown key(s): ${unknownLeafKeys.join(", ")}`,
        });
      }
      try {
        const rawTick = decodeRawShredInput(proof.shredLeaf);
        const parsed = await readWholeDataShred(rawTick);
        tick = parsed;

        const leafSlot = parseU64(proof.shredLeaf.slot, "shredLeaf.slot");
        const slotOk =
          proofSlot !== null && parsed.slot === proofSlot && leafSlot === proofSlot;
        checks.push({
          name: "shred_header_slot",
          ok: slotOk,
          elapsedMs: roundMs(nowMs() - tLeaf),
          detail: slotOk
            ? `Authenticated shred header slot (bytes 65..73 LE) matches slot ${parsed.slot.toString()}`
            : `Shred header slot (${parsed.slot.toString()}) or shredLeaf.slot (${leafSlot.toString()}) does not match proof.slot (${proofSlot?.toString() ?? "invalid"})`,
          computed: parsed.slot.toString(),
          expected: proofSlot?.toString() ?? String(proof.slot),
        });

        // Validate shredLeaf metadata matches raw shred header + top-level FEC index/root/seal
        const leafFecRoot = decodeBytes(proof.shredLeaf.fecRoot, 32);
        const leafFecSeal = decodeBytes(proof.shredLeaf.fecSeal, 64);
        const headerMetaOk =
          proof.shredLeaf.shredIndexInSet === parsed.shredIndexInSet &&
          proof.shredLeaf.fecSetIndex === parsed.fecSetIndex &&
          proof.fecIndex === parsed.fecIndex &&
          constantTimeEqual(parsed.headerSeal, leafFecSeal) &&
          (fecRootBytes === null || constantTimeEqual(leafFecRoot, fecRootBytes)) &&
          (fecSealBytes === null || constantTimeEqual(leafFecSeal, fecSealBytes));

        // A block ends in one tick, alone in the last FEC set: a batch of one entry, one hash, no transactions.
        // This hash is the blockhash, and it always stands at the same place.
        const payload = parsed.dataPayload;
        const isTick =
          parsed.shredIndexInSet === 0 &&
          payload.byteLength === 8 + 8 + 32 + 8 &&
          readU64LE(payload, 0) === 1n &&
          readU64LE(payload, 8) === 1n &&
          readU64LE(payload, 48) === 0n;
        const hashOffset = SOLANA_DATA_SHRED_HEADER_LEN + 16;
        const bhOffsetOk = proof.shredLeaf.blockhashOffset === hashOffset;
        const tickHash = isTick ? payload.subarray(16, 48) : new Uint8Array(0);
        const bhMatch =
          isTick && bhOffsetOk && blockhashBytes !== null && constantTimeEqual(tickHash, blockhashBytes);
        checks.push({
          name: "blockhash_commitment",
          ok: bhMatch,
          elapsedMs: roundMs(nowMs() - tLeaf),
          detail: bhMatch
            ? "The block closes with a tick of this hash, which makes it the blockhash"
            : !isTick
              ? "The shred does not hold the closing tick of a block (one entry with one hash and no transactions, at the start of its FEC set)"
              : !bhOffsetOk
                ? `blockhashOffset ${String(proof.shredLeaf.blockhashOffset)} is not ${hashOffset}, where the closing tick has its hash`
                : "Claimed blockhash is not the hash of the closing tick",
          computed: isTick ? encodeBase58(tickHash) : "no_closing_tick",
          expected: blockhashBytes ? encodeBase58(blockhashBytes) : String(proof.lastBlockhash ?? proof.blockhash),
        });

        // The shred carries its siblings itself, `shredBranch20B` has to be the same ones
        let embeddedProofOk =
          Array.isArray(proof.shredLeaf.shredBranch20B) &&
          proof.shredLeaf.shredBranch20B.length === parsed.proofSteps;
        if (embeddedProofOk) {
          for (let step = 0; step < parsed.proofSteps; step += 1) {
            const at = parsed.proofOff + step * MERKLE_STEP_BYTES;
            const embeddedSib = rawTick.subarray(at, at + MERKLE_STEP_BYTES);
            const expectedStep = decodeBranchStep(
              proof.shredLeaf.shredBranch20B[step],
              step,
              ((parsed.shredIndexInSet >>> step) & 1) === 0,
            );
            if (!constantTimeEqual(embeddedSib, expectedStep.sibling)) {
              embeddedProofOk = false;
              break;
            }
          }
        }

        // Verify `shredLeafHash(raw[64..proofOff])` + `shredBranch20B` -> `fecRoot`
        const leafHash = await shredLeafHash(parsed.leafPayload);
        const shredBranchRes = await verifyBlockIdBranch(
          leafHash,
          proof.shredLeaf.shredIndexInSet,
          proof.shredLeaf.shredBranch20B,
          leafFecRoot,
        );
        const merkleOk = headerMetaOk && embeddedProofOk && shredBranchRes.ok;
        checks.push({
          name: "shred_leaf_merkle",
          ok: merkleOk,
          elapsedMs: roundMs(nowMs() - tLeaf),
          detail: merkleOk
            ? `Tick shred leaf #${parsed.shredIndexInSet} verified to leader-signed FEC root`
            : !headerMetaOk
              ? "shredLeaf metadata (fecSetIndex/shredIndexInSet/fecRoot/fecSeal) conflicts with shred header or block proof"
              : !embeddedProofOk
                ? "Raw shred embedded Merkle proof bytes diverged from shredBranch20B"
                : `Shred leaf hash failed to match signed FEC root: ${shredBranchRes.detail}`,
          computed: shredBranchRes.computedBlockIdBase58,
          expected: encodeBase58(leafFecRoot),
        });
      } catch (err) {
        checks.push({
          name: "shred_leaf_commitment",
          ok: false,
          elapsedMs: roundMs(nowMs() - tLeaf),
          detail: err instanceof Error ? err.message : "Invalid shredLeaf commitment",
        });
      }
    }

    // 1b. The last shred of the same FEC set says that the block ends with it
    if (tick) {
      const tEnd = nowMs();
      let detail = "No FEC set comes behind the one with the closing tick";
      let ok = false;
      try {
        if (proof.lastShred === undefined) {
          throw new Error("MISSING_LAST_SHRED: Tier-1 block/tx proofs require the last shred of the block");
        }
        const last = await readWholeDataShred(decodePayload(proof.lastShred, "lastShred"));
        if (
          last.slot !== tick.slot ||
          last.fecIndex !== tick.fecIndex ||
          !constantTimeEqual(last.fecRoot, tick.fecRoot) ||
          !constantTimeEqual(last.headerSeal, tick.headerSeal)
        ) {
          throw new Error("lastShred does not belong to the FEC set with the closing tick");
        }
        if ((last.flags & SHRED_ENDS_BLOCK) === 0 || last.dataPayload.byteLength > 0) {
          throw new Error(`Shred #${last.shredIndex} does not end the block`);
        }
        ok = true;
      } catch (err) {
        detail = err instanceof Error ? err.message : "Invalid lastShred";
      }
      checks.push({ name: "block_end", ok, elapsedMs: roundMs(nowMs() - tEnd), detail });
    }

    // 2. Leader Ed25519 FEC seal + fail-closed leader authority pinning
    if (leaderBytes && fecRootBytes && fecSealBytes) {
      const sealRes = await verifyLeaderFecSeal(leaderBytes, fecRootBytes, fecSealBytes);
      if (!sealRes.ok) signatureFailed = true;
      checks.push({
        name: "leader_fec_seal",
        ok: sealRes.ok,
        elapsedMs: sealRes.elapsedMs,
        detail: sealRes.detail,
      });
    } else {
      signatureFailed = true;
      checks.push({
        name: "leader_fec_seal",
        ok: false,
        elapsedMs: 0,
        detail: "Missing leader, fecRoot, or fecSeal for Tier-1 proof",
      });
    }

    const tLeaderAuth = nowMs();
    if (!leaderBytes) {
      authorityRejected = true;
      checks.push({
        name: "trusted_leader_authority",
        ok: false,
        elapsedMs: roundMs(nowMs() - tLeaderAuth),
        detail: "UNTRUSTED_SIGNER: Missing or invalid 32-byte leader pubkey",
      });
    } else {
      const leaderShort = `${encodeBase58(leaderBytes).slice(0, 8)}...`;
      const pinned = parsePinnedKeyList(options?.trustedLeaders, 32);
      if (pinned.error) {
        authorityRejected = true;
        checks.push({
          name: "trusted_leader_authority",
          ok: false,
          elapsedMs: roundMs(nowMs() - tLeaderAuth),
          detail: `UNTRUSTED_SIGNER: Invalid trustedLeaders option (${pinned.error})`,
        });
      } else if (pinned.provided) {
        const matched = pinned.keys.some((pk) => constantTimeEqual(pk, leaderBytes));
        if (matched) {
          pinnedAuthorityMatches += 1;
          checks.push({
            name: "trusted_leader_authority",
            ok: true,
            elapsedMs: roundMs(nowMs() - tLeaderAuth),
            detail: `Leader ${leaderShort} matched pinned trustedLeaders (${pinned.keys.length} pinned)`,
          });
        } else {
          authorityRejected = true;
          checks.push({
            name: "trusted_leader_authority",
            ok: false,
            elapsedMs: roundMs(nowMs() - tLeaderAuth),
            detail: `UNTRUSTED_SIGNER: Leader ${leaderShort} is not in pinned trustedLeaders (${pinned.keys.length} pinned)`,
          });
        }
      } else if (allowUntrustedSelfSigned) {
        selfSignedOptIns += 1;
        checks.push({
          name: "trusted_leader_authority",
          ok: true,
          elapsedMs: roundMs(nowMs() - tLeaderAuth),
          detail: `UNTRUSTED_SELF_SIGNED: Leader ${leaderShort} accepted only via allowUntrustedSelfSigned=true (NOT pinned)`,
        });
      } else {
        authorityRejected = true;
        checks.push({
          name: "trusted_leader_authority",
          ok: false,
          elapsedMs: roundMs(nowMs() - tLeaderAuth),
          detail: `UNTRUSTED_SIGNER: No trustedLeaders pin provided for leader ${leaderShort}`,
        });
      }
    }

    // 3. Solana `block_id` 20-byte-truncated Merkle branch verification
    if (fecRootBytes && proof.fecIndex !== undefined && branchInput && blockIdBytes) {
      const branchRes = await verifyBlockIdBranch(
        fecRootBytes,
        proof.fecIndex,
        branchInput,
        blockIdBytes,
      );
      const levels = blockIdTreeLevels(proof.fecIndex + 1);
      const levelsOk = branchInput.length === levels;
      checks.push({
        name: "block_id_merkle_branch",
        ok: branchRes.ok && levelsOk,
        elapsedMs: branchRes.elapsedMs,
        detail: levelsOk
          ? branchRes.detail
          : `The tree over ${proof.fecIndex + 1} FEC sets and the parent has ${levels} levels, the branch has ${branchInput.length}`,
        computed: branchRes.computedBlockIdBase58,
        expected: branchRes.expectedBlockIdBase58,
      });
    } else {
      checks.push({
        name: "block_id_merkle_branch",
        ok: false,
        elapsedMs: 0,
        detail: "Missing fecRoot, fecIndex, blockIdBranch, or blockId for Tier-1 proof",
      });
    }

    // 4. Optional chained FEC root continuity bound directly to authenticated shred `[proofOff-32..proofOff]`
    if (proof.chainedRoot !== undefined || proof.chainedPrevFecRoot !== undefined) {
      const tChain = nowMs();
      try {
        if (!tick) {
          throw new Error("No authenticated shred to bind chainedRoot to.");
        }
        const shredChained = tick.chainedRoot;
        let ok = true;
        if (proof.chainedRoot !== undefined) {
          ok = ok && constantTimeEqual(decodeBytes(proof.chainedRoot, 32), shredChained);
        }
        if (proof.chainedPrevFecRoot !== undefined) {
          ok = ok && constantTimeEqual(decodeBytes(proof.chainedPrevFecRoot, 32), shredChained);
        }
        checks.push({
          name: "chained_fec_continuity",
          ok,
          elapsedMs: roundMs(nowMs() - tChain),
          detail: ok
            ? "Chained previous FEC root matches authenticated shred chained root"
            : "Claimed chainedRoot / chainedPrevFecRoot diverged from authenticated shred header",
          computed: encodeBase58(shredChained),
          expected: encodeBase58(
            decodeBytes((proof.chainedRoot ?? proof.chainedPrevFecRoot) as BytesInput, 32),
          ),
        });
      } catch (err) {
        checks.push({
          name: "chained_fec_continuity",
          ok: false,
          elapsedMs: roundMs(nowMs() - tChain),
          detail: err instanceof Error ? err.message : "Invalid chained FEC root inputs",
        });
      }
    }

    // 5. A transaction at its place in the entries, only to be followed once the block itself is read
    if (isTxKind && tick && leaderBytes && blockIdBytes) {
      transaction = await verifyTransactionInBlock(
        proof,
        { slot: tick.slot, leader: leaderBytes, blockId: blockIdBytes, tick },
        checks,
      );
    }
  }

  // ==========================================================================
  // PATH B: Tier-2 Account Proof V2 (Full Reconstruction of Account & Receipt)
  // ==========================================================================
  if (isAccountKind) {
    const tAcct = nowMs();
    let computedAccountHash: Uint8Array | null = null;
    let computedPayloadHash: Uint8Array | null = null;
    let anchorSlotVal: bigint | null = null;
    let anchorBlockIdBytes: Uint8Array | null = null;
    let resolvedAttestBytes: Uint8Array | null = null;

    // 1. Reconstruct `BLOOD_ACCOUNT_STATE_V2` (`accountHash`) from user-visible fields
    try {
      if (proof.pubkey === undefined) throw new Error("Missing account pubkey.");
      if (proofSlot === null) throw new Error("Missing or invalid account slot.");
      if (typeof proof.exists !== "boolean") throw new Error("Missing or invalid exists boolean.");
      if (typeof proof.sure !== "boolean") throw new Error("Missing or invalid sure boolean.");
      if (typeof proof.stale !== "boolean") throw new Error("Missing or invalid stale boolean.");
      if (typeof proof.executable !== "boolean") {
        throw new Error("Missing or invalid executable boolean.");
      }
      if (proof.accountHash === undefined) throw new Error("Missing accountHash.");

      const lamportsVal = parseU64(proof.lamports, "lamports");
      const rentEpochVal = parseU64(proof.rentEpoch, "rentEpoch");
      const spaceVal = parseU64(proof.space, "space");

      if (proof.exists) {
        if (lamportsVal === 0n) throw new Error("exists=true requires lamports > 0.");
        if (proof.owner === undefined || proof.owner === null) {
          throw new Error("exists=true requires non-null owner.");
        }
        if (proof.accountSlot === undefined || proof.accountSlot === null) {
          throw new Error("exists=true requires non-null accountSlot.");
        }
        if (proof.dataSha256 === undefined || proof.dataSha256 === null) {
          throw new Error("exists=true requires non-null dataSha256.");
        }
        if (spaceVal === 0n) {
          const dsha = decodeBytes(proof.dataSha256, 32);
          if (encodeHex(dsha) !== EMPTY_SHA256_HEX) {
            throw new Error("space=0 requires dataSha256 == SHA-256(empty).");
          }
        }
      } else {
        if (lamportsVal !== 0n) throw new Error("exists=false requires lamports == 0.");
        if (proof.owner !== null && proof.owner !== undefined) {
          throw new Error("exists=false requires owner == null.");
        }
        if (proof.executable !== false) throw new Error("exists=false requires executable == false.");
        if (rentEpochVal !== 0n) throw new Error("exists=false requires rentEpoch == 0.");
        if (spaceVal !== 0n) throw new Error("exists=false requires space == 0.");
        if (proof.dataSha256 !== null && proof.dataSha256 !== undefined) {
          throw new Error("exists=false requires dataSha256 == null.");
        }
        if (proof.accountSlot !== null && proof.accountSlot !== undefined) {
          throw new Error("exists=false requires accountSlot == null.");
        }
      }

      computedAccountHash = await computeAccountCommitmentV2({
        pubkey: proof.pubkey,
        slot: proofSlot,
        exists: proof.exists,
        accountSlot: proof.accountSlot,
        lamports: lamportsVal,
        owner: proof.owner,
        executable: proof.executable,
        rentEpoch: rentEpochVal,
        space: spaceVal,
        dataSha256: proof.dataSha256,
        sure: proof.sure,
        stale: proof.stale,
      });

      const claimedAccountHash = decodeBytes(proof.accountHash, 32);
      const acctMatch = constantTimeEqual(computedAccountHash, claimedAccountHash);
      checks.push({
        name: "account_commitment_v2",
        ok: acctMatch,
        elapsedMs: roundMs(nowMs() - tAcct),
        detail: acctMatch
          ? "Reconstructed BLOOD_ACCOUNT_STATE_V2 hash matches accountHash"
          : "Reconstructed BLOOD_ACCOUNT_STATE_V2 hash diverged from claimed accountHash (account field tampered)",
        computed: encodeBase58(computedAccountHash),
        expected: encodeBase58(claimedAccountHash),
      });
    } catch (err) {
      checks.push({
        name: "account_commitment_v2",
        ok: false,
        elapsedMs: roundMs(nowMs() - tAcct),
        detail: err instanceof Error ? err.message : "Failed to reconstruct BLOOD_ACCOUNT_STATE_V2",
      });
    }

    // 2. Reconstruct `BLOOD_PROOF_RECEIPT_V2` (`payloadHash`) & verify Ed25519 over REBUILT digest
    const tRec = nowMs();
    if (!proof.receipt || typeof proof.receipt !== "object") {
      signatureFailed = true;
      checks.push({
        name: "receipt_payload_v2",
        ok: false,
        elapsedMs: roundMs(nowMs() - tRec),
        detail: "Missing Tier-2 V2 receipt object",
      });
      checks.push({
        name: "attestation_receipt",
        ok: false,
        elapsedMs: 0,
        detail: "Missing Tier-2 Blood attestation receipt",
      });
    } else {
      const unknownReceiptKeys = findUnknownKeys(
        proof.receipt as unknown as Record<string, unknown>,
        ALLOWED_RECEIPT_V2_KEYS,
      );
      if (unknownReceiptKeys.length > 0) {
        checks.push({
          name: "strict_field_binding",
          ok: false,
          elapsedMs: 0,
          detail: `UNKNOWN_UNSIGNED_FIELD: receipt contains unknown key(s): ${unknownReceiptKeys.join(", ")}`,
        });
      }

      try {
        if (proof.receipt.version !== 2) {
          throw new Error(`Expected receipt.version === 2, got ${String(proof.receipt.version)}`);
        }
        if (proof.receipt.algorithm !== "Ed25519") {
          throw new Error(`Expected receipt.algorithm === "Ed25519", got ${String(proof.receipt.algorithm)}`);
        }
        resolvedAttestBytes = decodeBytes(proof.receipt.attestationPubkey, 32);
        const receiptSig = resolveAliasedBytes(
          proof.receipt.signature,
          proof.receipt.signature64,
          64,
          "receipt.signature",
        );
        const claimedPayloadHash = decodeBytes(proof.receipt.payloadHash, 32);

        if (proof.pubkey === undefined || proofSlot === null) {
          throw new Error("Missing pubkey or slot for receipt reconstruction.");
        }
        if (computedAccountHash === null) {
          throw new Error("Cannot reconstruct receipt without valid account_commitment_v2.");
        }
        if (typeof proof.sure !== "boolean" || typeof proof.stale !== "boolean") {
          throw new Error("Missing sure/stale booleans for receipt reconstruction.");
        }
        if (proof.anchorSlot === undefined || proof.anchorBlockId === undefined || proof.anchorBankHash === undefined) {
          throw new Error("Missing anchorSlot, anchorBlockId, or anchorBankHash.");
        }

        anchorSlotVal = parseU64(proof.anchorSlot, "anchorSlot");
        anchorBlockIdBytes = decodeBytes(proof.anchorBlockId, 32);
        const anchorBankHashBytes = decodeBytes(proof.anchorBankHash, 32);
        const tsMs = parseU64(proof.receipt.timestampMs, "receipt.timestampMs");

        const receiptPayloadBytes = encodeBloodProofReceiptV2({
          pubkey: proof.pubkey,
          slot: proofSlot,
          accountHash: computedAccountHash,
          sure: proof.sure,
          stale: proof.stale,
          anchorSlot: anchorSlotVal,
          anchorBlockId: anchorBlockIdBytes,
          anchorBankHash: anchorBankHashBytes,
          lastWriteSig: proof.lastWriteSig ?? null,
          timestampMs: tsMs,
        });
        computedPayloadHash = await sha256(receiptPayloadBytes);
        const payloadMatch = constantTimeEqual(computedPayloadHash, claimedPayloadHash);
        checks.push({
          name: "receipt_payload_v2",
          ok: payloadMatch,
          elapsedMs: roundMs(nowMs() - tRec),
          detail: payloadMatch
            ? "Reconstructed SHA-256(BLOOD_PROOF_RECEIPT_V2) matches receipt.payloadHash"
            : "Reconstructed SHA-256(BLOOD_PROOF_RECEIPT_V2) diverged from claimed receipt.payloadHash",
          computed: encodeBase58(computedPayloadHash),
          expected: encodeBase58(claimedPayloadHash),
        });

        // Verify Ed25519 signature strictly over the REBUILT `computedPayloadHash`!
        const attestRes = await verifyAttestationReceipt(
          resolvedAttestBytes,
          computedPayloadHash,
          receiptSig,
        );
        if (!attestRes.ok) signatureFailed = true;
        checks.push({
          name: "attestation_receipt",
          ok: attestRes.ok,
          elapsedMs: attestRes.elapsedMs,
          detail: attestRes.detail,
        });
      } catch (err) {
        signatureFailed = true;
        checks.push({
          name: "receipt_payload_v2",
          ok: false,
          elapsedMs: roundMs(nowMs() - tRec),
          detail: err instanceof Error ? err.message : "Failed to reconstruct BLOOD_PROOF_RECEIPT_V2",
        });
        checks.push({
          name: "attestation_receipt",
          ok: false,
          elapsedMs: 0,
          detail: "Attestation Ed25519 signature could not be verified on invalid V2 receipt",
        });
      }
    }

    // 3. Fail-closed attestation authority pinning
    const tAttestAuth = nowMs();
    if (!resolvedAttestBytes) {
      authorityRejected = true;
      checks.push({
        name: "trusted_attestation_authority",
        ok: false,
        elapsedMs: roundMs(nowMs() - tAttestAuth),
        detail: "UNTRUSTED_SIGNER: Missing or invalid 32-byte attestationPubkey",
      });
    } else {
      const attestShort = `${encodeBase58(resolvedAttestBytes).slice(0, 8)}...`;
      const pinned = parsePinnedKeyList(options?.trustedAttestationPubkeys, 32);
      if (pinned.error) {
        authorityRejected = true;
        checks.push({
          name: "trusted_attestation_authority",
          ok: false,
          elapsedMs: roundMs(nowMs() - tAttestAuth),
          detail: `UNTRUSTED_SIGNER: Invalid trustedAttestationPubkeys option (${pinned.error})`,
        });
      } else if (pinned.provided) {
        const matched = pinned.keys.some((pk) => constantTimeEqual(pk, resolvedAttestBytes!));
        if (matched) {
          pinnedAuthorityMatches += 1;
          checks.push({
            name: "trusted_attestation_authority",
            ok: true,
            elapsedMs: roundMs(nowMs() - tAttestAuth),
            detail: `Attestation key ${attestShort} matched pinned trustedAttestationPubkeys (${pinned.keys.length} pinned)`,
          });
        } else {
          authorityRejected = true;
          checks.push({
            name: "trusted_attestation_authority",
            ok: false,
            elapsedMs: roundMs(nowMs() - tAttestAuth),
            detail: `UNTRUSTED_SIGNER: Attestation key ${attestShort} is not in pinned trustedAttestationPubkeys (${pinned.keys.length} pinned)`,
          });
        }
      } else if (allowUntrustedSelfSigned) {
        selfSignedOptIns += 1;
        checks.push({
          name: "trusted_attestation_authority",
          ok: true,
          elapsedMs: roundMs(nowMs() - tAttestAuth),
          detail: `UNTRUSTED_SELF_SIGNED: Attestation key ${attestShort} accepted only via allowUntrustedSelfSigned=true (NOT pinned)`,
        });
      } else {
        authorityRejected = true;
        checks.push({
          name: "trusted_attestation_authority",
          ok: false,
          elapsedMs: roundMs(nowMs() - tAttestAuth),
          detail: `UNTRUSTED_SIGNER: No trustedAttestationPubkeys pin provided for attestation key ${attestShort}`,
        });
      }
    }

    // 4. L1 Block Anchor consistency & cryptographic verification
    if (anchorSlotVal !== null && anchorBlockIdBytes !== null) {
      if (anchorSlotVal > 0n) {
        if (!proof.l1BlockAnchor) {
          checks.push({
            name: "l1_block_anchor",
            ok: false,
            elapsedMs: 0,
            detail: `MISSING_L1_BLOCK_ANCHOR: anchorSlot ${anchorSlotVal.toString()} > 0 requires an authenticated l1BlockAnchor`,
          });
        } else {
          // The anchor is the proof of a block, nobody has asked for it.
          const anchorVerdict = await verifyBloodProof(
            proof.l1BlockAnchor as BloodProofBundle,
            { ...options, expected: undefined },
          );
          for (const c of anchorVerdict.checks) {
            checks.push({
              ...c,
              name: `l1BlockAnchor.${c.name}`,
            });
          }
          const anchorNotProven = anchorVerdict.trustLevel === "not_proven";
          if (anchorVerdict.trustLevel === "untrusted_rejected") {
            authorityRejected = true;
          } else if (anchorVerdict.trustLevel === "untrusted_self_signed") {
            selfSignedOptIns += 1;
          } else if (anchorVerdict.trustLevel === "trusted_pinned") {
            pinnedAuthorityMatches += 1;
          }

          let anchorBindOk = false;
          let anchorBindDetail = "l1BlockAnchor slot/blockId mismatch";
          try {
            const subSlot = parseU64(proof.l1BlockAnchor.slot, "l1BlockAnchor.slot");
            const subBid = decodeBytes(proof.l1BlockAnchor.blockId as BytesInput, 32);
            anchorBindOk =
              subSlot === anchorSlotVal && constantTimeEqual(subBid, anchorBlockIdBytes);
            anchorBindDetail = anchorBindOk
              ? `l1BlockAnchor verified and bound to anchorSlot ${anchorSlotVal.toString()} & anchorBlockId`
              : `l1BlockAnchor (slot=${subSlot.toString()}, blockId=${encodeBase58(subBid).slice(0, 8)}...) diverged from receipt anchor`;
          } catch (err) {
            anchorBindDetail = err instanceof Error ? err.message : anchorBindDetail;
          }
          if (anchorBindOk && !anchorVerdict.valid) {
            anchorBindDetail = anchorNotProven
              ? `${NOT_PROVEN} the receipt names a block that its l1BlockAnchor does not prove`
              : "The receipt names this block, but its l1BlockAnchor does not hold";
          }
          checks.push({
            name: "l1_block_anchor_binding",
            ok: anchorBindOk && anchorVerdict.valid,
            elapsedMs: 0,
            detail: anchorBindDetail,
          });
        }
      } else {
        // anchorSlot === 0: ensure anchorBlockId, anchorBankHash are all zeros and l1BlockAnchor is null/absent
        const bankZero =
          proof.anchorBankHash !== undefined &&
          isAllZero(decodeBytes(proof.anchorBankHash, 32));
        const zeroAnchorOk =
          isAllZero(anchorBlockIdBytes) &&
          bankZero &&
          (proof.l1BlockAnchor === null || proof.l1BlockAnchor === undefined);
        if (!zeroAnchorOk) {
          checks.push({
            name: "l1_block_anchor_binding",
            ok: false,
            elapsedMs: 0,
            detail:
              "anchorSlot == 0 requires zeroed anchorBlockId/anchorBankHash and null l1BlockAnchor",
          });
        }
      }
    }
  }

  // ==========================================================================
  // PATH C: Epoch Validator Set Root Pinning (applies to any proof carrying it)
  // ==========================================================================
  if (
    options?.trustedEpochValidatorSetRoot !== undefined ||
    proof.epochValidatorSetRoot !== undefined ||
    proof.epochInclusionProof !== undefined
  ) {
    const tEpoch = nowMs();
    try {
      if (options?.trustedEpochValidatorSetRoot !== undefined) {
        const pinnedEpochRoot = decodeBytes(options.trustedEpochValidatorSetRoot, 32);
        let rootMatchOk = true;
        if (proof.epochValidatorSetRoot !== undefined) {
          rootMatchOk = constantTimeEqual(
            decodeBytes(proof.epochValidatorSetRoot, 32),
            pinnedEpochRoot,
          );
        } else if (proof.epochInclusionProof === undefined) {
          rootMatchOk = false;
        }

        if (proof.epochInclusionProof !== undefined) {
          const inclRes = await verifyBlockIdBranch(
            proof.epochInclusionProof.leafHash,
            proof.epochInclusionProof.leafIndex,
            proof.epochInclusionProof.branch20B,
            pinnedEpochRoot,
          );
          const ok = rootMatchOk && inclRes.ok;
          if (ok) {
            pinnedAuthorityMatches += 1;
          } else {
            authorityRejected = true;
          }
          checks.push({
            name: "trusted_epoch_validator_set_root",
            ok,
            elapsedMs: roundMs(nowMs() - tEpoch),
            detail: ok
              ? `Epoch validator inclusion branch matched pinned root ${encodeBase58(pinnedEpochRoot).slice(0, 8)}...`
              : "UNTRUSTED_SIGNER: Epoch validator set inclusion or root diverged from pinned trustedEpochValidatorSetRoot",
          });
        } else if (rootMatchOk) {
          pinnedAuthorityMatches += 1;
          checks.push({
            name: "trusted_epoch_validator_set_root",
            ok: true,
            elapsedMs: roundMs(nowMs() - tEpoch),
            detail: `Proof epochValidatorSetRoot matched pinned root ${encodeBase58(pinnedEpochRoot).slice(0, 8)}...`,
          });
        } else {
          authorityRejected = true;
          checks.push({
            name: "trusted_epoch_validator_set_root",
            ok: false,
            elapsedMs: roundMs(nowMs() - tEpoch),
            detail:
              proof.epochValidatorSetRoot === undefined
                ? "UNTRUSTED_SIGNER: Proof missing epochValidatorSetRoot required by trustedEpochValidatorSetRoot option"
                : "UNTRUSTED_SIGNER: Proof epochValidatorSetRoot diverged from pinned trustedEpochValidatorSetRoot",
          });
        }
      } else if (
        allowUntrustedSelfSigned &&
        proof.epochInclusionProof !== undefined &&
        proof.epochValidatorSetRoot !== undefined
      ) {
        const inclRes = await verifyBlockIdBranch(
          proof.epochInclusionProof.leafHash,
          proof.epochInclusionProof.leafIndex,
          proof.epochInclusionProof.branch20B,
          proof.epochValidatorSetRoot,
        );
        selfSignedOptIns += 1;
        checks.push({
          name: "trusted_epoch_validator_set_root",
          ok: inclRes.ok,
          elapsedMs: roundMs(nowMs() - tEpoch),
          detail: inclRes.ok
            ? "UNTRUSTED_SELF_SIGNED: Epoch inclusion proof verified against self-supplied root (NOT pinned)"
            : `Epoch inclusion proof failed against self-supplied root: ${inclRes.detail}`,
        });
      } else {
        authorityRejected = true;
        checks.push({
          name: "trusted_epoch_validator_set_root",
          ok: false,
          elapsedMs: roundMs(nowMs() - tEpoch),
          detail:
            "UNTRUSTED_SIGNER: Top-level epochValidatorSetRoot / epochInclusionProof requires pinned options.trustedEpochValidatorSetRoot",
        });
      }
    } catch (err) {
      authorityRejected = true;
      checks.push({
        name: "trusted_epoch_validator_set_root",
        ok: false,
        elapsedMs: roundMs(nowMs() - tEpoch),
        detail: `UNTRUSTED_SIGNER: ${err instanceof Error ? err.message : "Invalid epochValidatorSetRoot inputs"}`,
      });
    }
  }

  // ==========================================================================
  // PATH D: Tier-1 Compressed Accounts of Light
  // ==========================================================================
  if (isCompressedKind) {
    const root = await verifyCompressedAccount(proof, checks);
    if (root !== null) {
      const pinnedRoots = parsePinnedKeyList(options?.trustedOnchainRoots, 32);
      const isPinned = pinnedRoots.keys.some((pinned) => constantTimeEqual(pinned, root));
      let detail: string;
      if (isPinned) {
        pinnedAuthorityMatches += 1;
        detail = `The root is one of the ${pinnedRoots.keys.length} pinned in trustedOnchainRoots`;
      } else if (pinnedRoots.provided) {
        authorityRejected = true;
        detail = pinnedRoots.error
          ? `UNTRUSTED_SIGNER: Invalid trustedOnchainRoots option (${pinnedRoots.error})`
          : "UNTRUSTED_SIGNER: The root is not one of those pinned in trustedOnchainRoots";
      } else if (allowUntrustedSelfSigned) {
        selfSignedOptIns += 1;
        detail = "UNTRUSTED_SELF_SIGNED: The root is accepted only via allowUntrustedSelfSigned=true (NOT pinned)";
      } else {
        authorityRejected = true;
        detail =
          "UNTRUSTED_SIGNER: No trustedOnchainRoots. Read them out of the account of the tree, from another node (readStateTreeRoots)";
      }
      checks.push({
        name: "trusted_poseidon_root",
        ok: isPinned || (!pinnedRoots.provided && allowUntrustedSelfSigned),
        elapsedMs: 0,
        detail,
        computed: encodeBase58(root),
      });
    }
  }

  // ==========================================================================
  // Is it the answer to the question?
  // ==========================================================================
  if (options?.expected !== undefined) {
    const { expected } = options;
    const named = typeof expected === "object" && expected !== null ? Object.entries(expected) : [];
    if (named.length === 0) {
      checks.push({
        name: "expected",
        ok: false,
        elapsedMs: 0,
        detail: "NOT_THE_ANSWER: options.expected names nothing. It has to be an object such as { pubkey }",
      });
    }
    for (const [what, wanted] of named) checks.push(compareExpected(proof, what, wanted));
  }

  if (checks.length === 0) {
    authorityRejected = true;
    checks.push({
      name: "proof_structure",
      ok: false,
      elapsedMs: 0,
      detail: `No verifiable cryptographic checks executed for proof kind "${String(proof.kind)}"`,
    });
  }

  const failed = checks.filter((c) => !c.ok);
  const allChecksOk = checks.length > 0 && failed.length === 0;
  let trustLevel: BloodProofTrustLevel;
  if (authorityRejected || signatureFailed || !allChecksOk) {
    const onlyNotProven =
      !authorityRejected && !signatureFailed && failed.every((c) => c.detail.startsWith(NOT_PROVEN));
    trustLevel = onlyNotProven ? "not_proven" : "untrusted_rejected";
  } else if (selfSignedOptIns > 0) {
    trustLevel = "untrusted_self_signed";
  } else if (pinnedAuthorityMatches > 0) {
    trustLevel = "trusted_pinned";
  } else if (allowUntrustedSelfSigned) {
    trustLevel = "untrusted_self_signed";
  } else {
    trustLevel = "untrusted_rejected";
  }

  const valid = allChecksOk && trustLevel !== "untrusted_rejected";
  return {
    valid,
    tier,
    trustLevel,
    checks,
    totalMs: roundMs(nowMs() - startTotal),
    ...(valid && transaction ? { transaction } : {}),
  };
}
