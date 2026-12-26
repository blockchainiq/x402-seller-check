import { privateKeyToAccount, generatePrivateKey } from "viem/accounts";
import { expect, it } from "vitest";
import { recoverSigner } from "../src/receipt.ts";

const types = { ConformanceReceipt: [{ name: "resource", type: "string" }, { name: "testedAt", type: "uint64" }, { name: "score", type: "uint8" }] } as const;
const domain = { name: "test", version: "1", chainId: 8453 } as const;

it("recovers the signer, and a changed receipt does not match", async () => {
  const account = privateKeyToAccount(generatePrivateKey());
  const message = { resource: "https://example.com/paid", testedAt: 1798247548, score: 100 };
  const signature = await account.signTypedData({ domain, types, primaryType: "ConformanceReceipt", message: { ...message, testedAt: BigInt(message.testedAt) } });
  const receipt = { domain, types, primaryType: "ConformanceReceipt", message, signature };
  expect(await recoverSigner(receipt)).toBe(account.address);
  expect(await recoverSigner({ ...receipt, message: { ...message, score: 10 } })).not.toBe(account.address);
});
