import { parseSolanaTransaction, verifyBloodProof, encodeBase58, type BloodProofBundle } from "../vendor/blood-verify.ts";

export type Check = { name: string; isOk: boolean; detail: string };
export type Verdict = { isProven: boolean; blockId: string | null; leader: string; checks: Check[]; why: string | null };

/**
 * Does the arithmetic of a proof: the transaction lies, byte for byte, in the block that `leader` sealed, and `wallet` signed it.
 * `leader` has to come from somebody else than the server that handed out the proof.
 */
export async function checkProof(proof: BloodProofBundle, asked: { signature: string; wallet: string; slot: number; leader: string }): Promise<Verdict> {
  const { signature, wallet, slot, leader } = asked;
  const verdict = await verifyBloodProof(proof, { trustedLeaders: [leader], expected: { signature, slot } });
  const checks: Check[] = verdict.checks.map(({ name, ok, detail }) => ({ name, isOk: ok, detail: detail ?? "" }));
    if (verdict.valid && verdict.transaction) {
    const isSigned = parseSolanaTransaction(verdict.transaction.bytes).signers.some((key) => encodeBase58(key) === wallet);
    checks.push({ name: "wallet_signed", isOk: isSigned, detail: isSigned ? `Signed by ${wallet}` : "This wallet did not sign the transaction" });
  }
  const isProven = verdict.valid && verdict.trustLevel === "trusted_pinned";
  const failed = checks.find(({ isOk, name }) => !isOk && name !== "wallet_signed");
  return { isProven, blockId: isProven ? String(proof.blockId) : null, leader, checks, why: isProven ? null : (failed?.detail ?? "The proof does not hold") };
}
