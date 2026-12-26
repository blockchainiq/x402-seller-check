/** Network, address and asset helpers for x402 payment challenges. */
const EVM_ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const BASE58_ADDRESS = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

export function isEvmAddress(value: string): boolean {
  return EVM_ADDRESS.test(value);
}

/** A Solana-style address: base58, 32 to 44 characters. */
export function isBase58Address(value: string): boolean {
  return BASE58_ADDRESS.test(value);
}

const NETWORK_LABELS: Readonly<Record<string, string>> = {
  "eip155:1": "Ethereum",
  "eip155:10": "Optimism",
  "eip155:56": "BNB Chain",
  "eip155:137": "Polygon",
  "eip155:8453": "Base",
  "eip155:42161": "Arbitrum",
  "eip155:42220": "Celo",
  "eip155:43114": "Avalanche",
  "eip155:84532": "Base Sepolia",
  "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp": "Solana",
  "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1": "Solana Devnet",
};

/** Short names a caller may use for ?network=, mapped to the CAIP-2 id the tables hold. */
const NETWORK_ALIASES: Readonly<Record<string, string>> = {
  base: "eip155:8453",
  "base-mainnet": "eip155:8453",
  "base-sepolia": "eip155:84532",
  ethereum: "eip155:1",
  mainnet: "eip155:1",
  optimism: "eip155:10",
  bnb: "eip155:56",
  polygon: "eip155:137",
  arbitrum: "eip155:42161",
  celo: "eip155:42220",
  avalanche: "eip155:43114",
  solana: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
  "solana-devnet": "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
};

/**
 * The CAIP-2 id for a network written either way: a known short name (the x402 v1 spelling, "base") is mapped to
 * its CAIP-2 id, anything else is returned as given. Listings of x402 v1 resources carry the short name.
 */
export function resolveNetwork(input: string): string {
  const t = input.trim();
  return NETWORK_ALIASES[t.toLowerCase()] ?? t;
}

/** "Base" for eip155:8453 and for the v1 spelling "base"; an id this file does not know is shown as it is. */
export function networkLabel(network: string): string {
  const id = resolveNetwork(network);
  return NETWORK_LABELS[id] ?? NETWORK_LABELS[id.toLowerCase()] ?? network;
}

/** Circle's USDC on some networks: [network, contract or mint, symbol]. Any other asset is shown by its address, never guessed. */
export const KNOWN_ASSETS: ReadonlyArray<readonly [network: string, asset: string, symbol: string]> = [
  ["eip155:8453", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "USDC"],
  ["eip155:84532", "0x036CbD53842c5426634e7929541eC2318f3dCF7e", "USDC"],
  ["eip155:1", "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "USDC"],
  ["eip155:42161", "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", "USDC"],
  ["eip155:137", "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", "USDC"],
  ["eip155:10", "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", "USDC"],
  ["solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", "USDC"],
];

const ASSET_SYMBOLS = new Map(KNOWN_ASSETS.map(([network, asset, symbol]) => [`${network.toLowerCase()}|${asset.toLowerCase()}`, symbol]));

/** "USDC" for a known stablecoin contract on its network; otherwise null (the caller shows the short address). */
export function assetSymbol(network: string, asset: string | null): string | null {
  if (!asset) return null;
  // The v1 spelling of a network ("base") is the same network as its CAIP-2 id.
  return ASSET_SYMBOLS.get(`${resolveNetwork(network).toLowerCase()}|${asset.toLowerCase()}`) ?? null;
}

