import { decodeBase58, encodeBase58, sha256 } from "../vendor/blood-verify.ts";

export { decodeBase58, encodeBase58 };

/** Blood Client answers everything here. */
export const BLOOD_RPC = "https://rpc.bloodclient.app";
export const BLOOD_WS = "wss://rpc.bloodclient.app";
export const BLOOD_NODE = "https://node.bloodclient.app/state";
export const BLOOD_MARKET = "https://bloodclient.app/api/v1";
/** Somebody who is not Blood Client: names the leader of a slot and gives a second opinion on results. */
export const WITNESS_RPC = "https://solana-rpc.publicnode.com";

export const WSOL = "So11111111111111111111111111111111111111112";
export const STABLES = new Set([
  "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
  "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
  "USD1ttGY1N17NEEHLmELoaybftRBUSErhqYiQzvEmuB",
  "CASHx9KJUStyftLFWGvEVf59SGeG9sh5FfcnZMVPCASH",
  "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo", // PYUSD
  "2u1tszSeqZ3qBWF3uNGPFc8TzMk2tdiwknnRMWGWjGWH", // USDG
  "USDSwr9ApdHk5bvJKMjzff41FfuX8bSxdKcR81vTwcA",
]);

export const TOKEN_PROGRAMS = ["TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"] as const;
export const ATA_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

const TIMEOUT_MS = 15_000;

/** The server answered, and the answer was no. `code` is the one of JSON-RPC. */
export class RpcError extends Error {
  code: number;
  constructor(message: string, code: number) {
    super(message);
    this.code = code;
  }
}

export async function rpc<T>(url: string, method: string, params: unknown[]): Promise<T> {
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const answer = (await response.json()) as { result?: T; error?: { code: number; message: string } };
  if (answer.error) throw new RpcError(answer.error.message, answer.error.code);
  if (!response.ok || answer.result === undefined) throw new RpcError(`${method} answered ${response.status}`, response.status);
  return answer.result;
}

export async function getJson<T>(url: string): Promise<T> {
  const response = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (!response.ok) throw new RpcError(`${new URL(url).pathname} answered ${response.status}`, response.status);
  return (await response.json()) as T;
}

/** Tries again when the line breaks or the server is busy, never when it has said no. */
export async function patiently<T>(ask: () => Promise<T>, tries = 3): Promise<T> {
  for (let left = tries; ; left--) {
    try {
      return await ask();
    } catch (error) {
      const isFinal = error instanceof RpcError && error.code !== 429 && !(error.code >= 500);
      if (isFinal || left <= 1) throw error;
      await new Promise((done) => setTimeout(done, 500 * (tries - left + 1)));
    }
  }
}

/** Runs `work` over `items`, at most `width` at a time, and keeps their order. */
export async function pooled<T, R>(items: readonly T[], width: number, work: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const lane = async () => {
    while (next < items.length) {
      const index = next++;
      out[index] = await work(items[index], index);
    }
  };
  await Promise.all(Array.from({ length: Math.min(width, items.length) }, lane));
  return out;
}

const isBytes = (text: string, length: number) => {
  try {
    return decodeBase58(text).length === length;
  } catch {
    return false;
  }
};
export const isAddress = (text: string) => text.length >= 32 && text.length <= 44 && isBytes(text, 32);
export const isSignature = (text: string) => text.length >= 64 && text.length <= 88 && isBytes(text, 64);

// Whether 32 bytes are a point of the curve. An address that a program derives must not be one.
const P = 2n ** 255n - 19n;
const power = (base: bigint, exponent: bigint) => {
  let [result, b] = [1n, base % P];
  for (let e = exponent; e; e >>= 1n) {
    if (e & 1n) result = (result * b) % P;
    b = (b * b) % P;
  }
  return result;
};
const D = ((P - 121_665n) * power(121_666n, P - 2n)) % P;

export function isOnCurve(bytes: Uint8Array): boolean {
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(i === 31 ? bytes[i] & 127 : bytes[i]);
  const square = (y * y) % P;
  const x2 = (((square - 1n + P) % P) * power((D * square + 1n) % P, P - 2n)) % P;
  return x2 === 0n || power(x2, (P - 1n) / 2n) === 1n;
}

/** The account where a wallet holds a coin by default. It has a history even after it is closed. */
export async function tokenAccountOf(wallet: string, mint: string, program: string): Promise<string> {
  const seeds = [wallet, program, mint].map((key) => decodeBase58(key));
  const tail = new TextEncoder().encode("ProgramDerivedAddress");
  for (let bump = 255; bump >= 0; bump--) {
    const parts = [...seeds, new Uint8Array([bump]), decodeBase58(ATA_PROGRAM), tail];
    const bytes = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
    let at = 0;
    for (const part of parts) {
      bytes.set(part, at);
      at += part.length;
    }
    const hash = await sha256(bytes);
    if (!isOnCurve(hash)) return encodeBase58(hash);
  }
  throw new Error("No address for this token account");
}
