import { recoverTypedDataAddress } from "viem";

/** Checks a signed Blockchain IQ Index receipt: was this exact statement signed by the published key? */
export const KEYS_URL = "https://www.blockchainiq.co/api/x402/v1/oracle/keys";
export const RECEIPT_URL = "https://www.blockchainiq.co/api/x402/index/receipt.json";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function recoverSigner(receipt: any): Promise<string> {
  const { domain, types, primaryType, message, signature } = receipt;
  return recoverTypedDataAddress({ domain, types, primaryType, message: { ...message, testedAt: BigInt(message.testedAt) }, signature });
}

export async function checkReceipt(url: string): Promise<{ valid: boolean; signer: string; publishedSigner: string; message: Record<string, unknown> }> {
  const get = async (u: string) => {
    const r = await fetch(u, { signal: AbortSignal.timeout(15000) });
    const body = await r.json();
    if (!r.ok) throw new Error(body?.error ?? `HTTP ${r.status}`);
    return body;
  };
  const [{ receipt }, keys] = await Promise.all([get(`${RECEIPT_URL}?url=${encodeURIComponent(url)}`), get(KEYS_URL)]);
  const signer = await recoverSigner(receipt);
  const publishedSigner: string = keys.data.ecdsa.signer;
  return { valid: signer.toLowerCase() === publishedSigner.toLowerCase(), signer, publishedSigner, message: receipt.message };
}
