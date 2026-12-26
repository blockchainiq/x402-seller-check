import type { Challenge } from "./inspect.ts";
import { isBase58Address, isEvmAddress, resolveNetwork } from "./networks.ts";

/**
 * Conformance score, method v1, as used by the Blockchain IQ x402 Conformance Index.
 * It judges one unpaid answer only. It never pays, so it cannot say whether the paid call delivers.
 */
export const POINTS = { returned402: 30, v2: 15, validOffer: 20, matchesListing: 10, schema: 15, price: 10 } as const;
export type Part = keyof typeof POINTS;
export interface Offer { network: string | null; asset: string | null; payTo: string | null }
export interface Score {
  score: number;
  /** 100 when a directory listing was supplied to compare with, otherwise 90. */
  outOf: number;
  /** A letter only when all six checks ran, so it can be compared with the Index. */
  grade: "A" | "B" | "C" | "D" | "F" | null;
  parts: Record<Part, number | null>;
}

const CAIP2 = /^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$/;
const SCHEME = /^[a-z][a-z0-9_-]{0,39}$/i;

export function gradeFor(score: number): "A" | "B" | "C" | "D" | "F" {
  return score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
}

function validAddress(network: string, value: string | null): boolean {
  if (!value) return false;
  if (network.startsWith("eip155:")) return isEvmAddress(value);
  if (network.startsWith("solana:")) return isBase58Address(value);
  return value.length <= 256 && !/\s/.test(value);
}

const key = (o: Offer) => {
  const network = resolveNetwork(o.network ?? "");
  const norm = (v: string | null) => (network.startsWith("eip155:") ? (v ?? "").toLowerCase() : (v ?? ""));
  return [network, norm(o.asset), norm(o.payTo)].join("|");
};

export function scoreAnswer(status: number, challenge: Pick<Challenge, "version" | "options" | "extensions"> | null, listing?: Offer): Score {
  const outOf = listing ? 100 : 90;
  const first = challenge?.options[0];
  if (status !== 402 || !challenge || !first) {
    return { score: 0, outOf, grade: "F", parts: { returned402: 0, v2: 0, validOffer: 0, matchesListing: listing ? 0 : null, schema: 0, price: 0 } };
  }
  const network = resolveNetwork(first.network ?? "");
  const offerOk = SCHEME.test(first.scheme ?? "") && CAIP2.test(network) && validAddress(network, first.asset) && validAddress(network, first.payTo);
  const schema = challenge.extensions.includes("bazaar") || Boolean(first.raw.outputSchema);
  const price = /^\d{1,78}$/.test(first.amount ?? "") && BigInt(first.amount!) > 0n;
  const parts: Record<Part, number | null> = {
    returned402: POINTS.returned402,
    v2: challenge.version === 2 ? POINTS.v2 : 0,
    validOffer: offerOk ? POINTS.validOffer : 0,
    matchesListing: listing ? (challenge.options.some((o) => key(o) === key(listing)) ? POINTS.matchesListing : 0) : null,
    schema: schema ? POINTS.schema : 0,
    price: price ? POINTS.price : 0,
  };
  const score = Object.values(parts).reduce<number>((a, b) => a + (b ?? 0), 0);
  return { score, outOf, grade: listing ? gradeFor(score) : null, parts };
}
