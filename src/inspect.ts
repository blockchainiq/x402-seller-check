/**
 * The 402 Inspector: send ONE unpaid GET to a URL the visitor gives us, decode the x402 payment challenge it
 * returns, and check the challenge against the x402 specification. Nothing is paid and nothing is settled.
 *
 * Because the server fetches a visitor-supplied URL, this file is the SSRF boundary:
 * - https only, port 443 only, no credentials in the URL, no redirects followed;
 * - the host is resolved at CONNECT time by a lookup function that refuses any private, loopback, link-local,
 *   carrier-grade-NAT, multicast or reserved address (IPv4 and IPv6, including IPv4-mapped IPv6), so a DNS answer
 *   that changes between check and connect cannot reach an internal address;
 * - a short timeout and a hard cap on the bytes read.
 *
 * Protocol facts: x402 v2 specification, section 5.1 (PaymentRequired, carried base64-encoded in the
 * PAYMENT-REQUIRED header on HTTP; a JSON body is also read, which is how v1 servers answer).
 */
import dns from "node:dns";
import https from "node:https";
import net from "node:net";
import {
  assetSymbol,
  isBase58Address,
  isEvmAddress,
  networkLabel,
  resolveNetwork,
} from "./networks.ts";

export const INSPECT_TIMEOUT_MS = 6000;
export const INSPECT_MAX_BYTES = 128 * 1024;
export const INSPECT_USER_AGENT = "x402-seller-check/0.1 (+https://www.blockchainiq.co/agents/inspector)";

// ------------------------------------------------------------------ address safety

/** True for any address a public-internet fetch must never reach. Anything that does not parse as an IP is refused too. */
export function isBlockedAddress(address: string): boolean {
  const family = net.isIP(address);
  if (family === 4) return blockedV4(address);
  if (family === 6) return blockedV6(address);
  return true;
}

function blockedV4(address: string): boolean {
  const p = address.split(".").map(Number);
  const [a, b, c] = p as [number, number, number, number];
  if (a === 0 || a === 10 || a === 127) return true; // this network, private, loopback
  if (a === 100 && b >= 64 && b <= 127) return true; // carrier-grade NAT
  if (a === 169 && b === 254) return true; // link-local, includes the cloud metadata address
  if (a === 172 && b >= 16 && b <= 31) return true; // private
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF protocol assignments, TEST-NET-1
  if (a === 192 && b === 168) return true; // private
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast, reserved, broadcast
  return false;
}

function blockedV6(address: string): boolean {
  const lower = address.toLowerCase();
  // IPv4-mapped (::ffff:a.b.c.d or ::ffff:hhhh:hhhh) and the deprecated IPv4-compatible form carry an IPv4 address.
  const mapped = lower.match(/^(?:0{0,4}:){0,5}(?:ffff:)?(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (mapped) return blockedV4(mapped[1]!);
  const hexMapped = lower.match(/^(?:0{0,4}:){0,5}ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hexMapped) {
    const hi = parseInt(hexMapped[1]!, 16);
    const lo = parseInt(hexMapped[2]!, 16);
    return blockedV4(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
  }
  if (lower === "::" || lower === "::1") return true;
  const first = parseInt(lower.split(":")[0] || "0", 16);
  if ((first & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
  if ((first & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((first & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  if (lower.startsWith("64:ff9b:")) return true; // NAT64: can map to an IPv4 address
  if (lower.startsWith("2001:db8:") || lower.startsWith("2001:0db8:")) return true; // documentation
  return false;
}

/** A DNS lookup that only ever answers with public addresses; used as the connect-time `lookup` of the request. */
export function safeLookup(
  hostname: string,
  options: dns.LookupOptions,
  callback: (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void,
): void {
  dns.lookup(hostname, { ...options, all: true, verbatim: true }, (err, addresses) => {
    if (err) return callback(err, "", 0);
    const list = (addresses as dns.LookupAddress[]).filter((a) => !isBlockedAddress(a.address));
    if (list.length === 0) {
      const e: NodeJS.ErrnoException = new Error("The host resolves only to non-public addresses.");
      e.code = "EBLOCKEDADDR";
      return callback(e, "", 0);
    }
    if (options.all) return callback(null, list);
    return callback(null, list[0]!.address, list[0]!.family);
  });
}

// ------------------------------------------------------------------ the URL

export type UrlCheck = { ok: true; url: URL } | { ok: false; error: string };

/** The visitor's input as an https URL we are willing to fetch, or the reason we are not. */
export function parseTarget(input: unknown): UrlCheck {
  if (typeof input !== "string") return { ok: false, error: "Enter a URL." };
  const text = input.trim();
  if (text === "" || text.length > 2048) return { ok: false, error: "Enter a URL of up to 2,048 characters." };
  let url: URL;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`);
  } catch {
    return { ok: false, error: "That does not look like a URL." };
  }
  if (url.protocol !== "https:") return { ok: false, error: "Only https URLs can be inspected." };
  if (url.username || url.password) return { ok: false, error: "URLs with a username or password are not accepted." };
  if (url.port !== "" && url.port !== "443") return { ok: false, error: "Only the standard https port (443) is allowed." };
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(host) !== 0) {
    if (isBlockedAddress(host)) return { ok: false, error: "That address is not on the public internet." };
  } else if (!host.includes(".") || /\.(local|localhost|internal|lan|home|corp|test)$/i.test(host) || host === "localhost") {
    return { ok: false, error: "Enter a public host name." };
  }
  return { ok: true, url };
}

// ------------------------------------------------------------------ the request

export interface Fetched {
  status: number;
  headers: Record<string, string>;
  body: string;
  truncated: boolean;
  ms: number;
}

/** One GET with no redirects, a timeout, a byte cap and the connect-time address check. */
export function fetchOnce(url: URL, timeoutMs = INSPECT_TIMEOUT_MS): Promise<Fetched> {
  return fetchPublic(url, { timeoutMs });
}

export interface PublicFetchOptions {
  timeoutMs?: number;
  /** GET unless a listing says POST; a POST is sent with no body. */
  method?: "GET" | "POST";
  maxBytes?: number;
  userAgent?: string;
  accept?: string;
}

/** The one outbound request every visitor-supplied URL goes through (inspector, re-test, site grader). Never follows a redirect. */
export function fetchPublic(url: URL, options: PublicFetchOptions = {}): Promise<Fetched> {
  const timeoutMs = options.timeoutMs ?? INSPECT_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? INSPECT_MAX_BYTES;
  const method = options.method ?? "GET";
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const req = https.request(
      {
        protocol: "https:",
        hostname: url.hostname.replace(/^\[|\]$/g, ""),
        port: 443,
        path: `${url.pathname}${url.search}`,
        method,
        lookup: safeLookup as unknown as typeof dns.lookup,
        headers: {
          "User-Agent": options.userAgent ?? INSPECT_USER_AGENT,
          Accept: options.accept ?? "application/json, */*;q=0.5",
          ...(method === "POST" ? { "Content-Length": "0" } : {}),
        },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        let truncated = false;
        res.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > maxBytes) {
            truncated = true;
            chunks.push(chunk.subarray(0, Math.max(0, chunk.length - (size - maxBytes))));
            res.destroy();
            return;
          }
          chunks.push(chunk);
        });
        const finish = () => {
          const headers: Record<string, string> = {};
          for (const [k, v] of Object.entries(res.headers)) headers[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v ?? "");
          resolve({ status: res.statusCode ?? 0, headers, body: Buffer.concat(chunks).toString("utf8"), truncated, ms: Date.now() - started });
        };
        res.on("end", finish);
        res.on("close", finish);
        res.on("error", finish);
      },
    );
    req.on("timeout", () => req.destroy(Object.assign(new Error("The server took too long to answer."), { code: "ETIMEDOUT" })));
    req.on("error", reject);
    req.end();
  });
}

/** A plain-English reason for a failed request; never the raw error text of a lower layer. */
export function describeFetchError(error: unknown): string {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  if (code === "EBLOCKEDADDR") return "That host resolves only to non-public addresses, so it was not contacted.";
  if (code === "ENOTFOUND" || code === "EAI_AGAIN") return "That host name could not be found.";
  if (code === "ETIMEDOUT") return "The server took too long to answer.";
  if (code === "ECONNREFUSED" || code === "ECONNRESET") return "The server refused or dropped the connection.";
  if (typeof code === "string" && code.startsWith("ERR_TLS")) return "The server's TLS certificate or handshake failed.";
  if (code === "CERT_HAS_EXPIRED" || code === "DEPTH_ZERO_SELF_SIGNED_CERT" || code === "UNABLE_TO_VERIFY_LEAF_SIGNATURE") {
    return "The server's TLS certificate is not valid.";
  }
  return "The request could not be completed.";
}

// ------------------------------------------------------------------ decoding

export interface PaymentOption {
  scheme: string | null;
  network: string | null;
  networkLabel: string | null;
  amount: string | null;
  asset: string | null;
  assetSymbol: string | null;
  /** The price in whole tokens when the asset is a stablecoin we know (6 decimals), else null. */
  price: string | null;
  payTo: string | null;
  maxTimeoutSeconds: number | null;
  extra: Record<string, unknown> | null;
  raw: Record<string, unknown>;
}

export interface Challenge {
  /** Where the challenge was read from. */
  source: "PAYMENT-REQUIRED header" | "JSON body";
  version: number | null;
  error: string | null;
  resourceUrl: string | null;
  description: string | null;
  serviceName: string | null;
  options: PaymentOption[];
  extensions: string[];
  raw: unknown;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const text = (v: unknown): string | null => (typeof v === "string" && v.trim() !== "" ? v : null);

/** Atomic units to whole tokens for a 6-decimal stablecoin, as a plain decimal string. */
export function formatSixDecimals(atomic: string): string | null {
  if (!/^\d{1,30}$/.test(atomic)) return null;
  const padded = atomic.padStart(7, "0");
  const whole = padded.slice(0, -6).replace(/^0+(?=\d)/, "");
  const frac = padded.slice(-6).replace(/0+$/, "");
  return frac === "" ? whole : `${whole}.${frac}`;
}

function toOption(raw: Record<string, unknown>): PaymentOption {
  const networkRaw = text(raw.network);
  const asset = text(raw.asset);
  // v2 names the price "amount"; v1 named it "maxAmountRequired".
  const amount = text(raw.amount) ?? text(raw.maxAmountRequired) ?? (typeof raw.amount === "number" ? String(raw.amount) : null);
  const symbol = networkRaw ? assetSymbol(networkRaw, asset) : null;
  const timeout = typeof raw.maxTimeoutSeconds === "number" ? raw.maxTimeoutSeconds : null;
  return {
    scheme: text(raw.scheme),
    network: networkRaw,
    networkLabel: networkRaw ? networkLabel(networkRaw) : null,
    amount,
    asset,
    assetSymbol: symbol,
    price: amount && symbol === "USDC" ? formatSixDecimals(amount) : null,
    payTo: text(raw.payTo),
    maxTimeoutSeconds: timeout,
    extra: isObject(raw.extra) ? raw.extra : null,
    raw,
  };
}

function fromObject(obj: Record<string, unknown>, source: Challenge["source"]): Challenge | null {
  if (!Array.isArray(obj.accepts) && obj.x402Version === undefined) return null;
  const resource = isObject(obj.resource) ? obj.resource : null;
  const accepts = Array.isArray(obj.accepts) ? obj.accepts.filter(isObject) : [];
  return {
    source,
    version: typeof obj.x402Version === "number" ? obj.x402Version : null,
    error: text(obj.error),
    // v1 put the resource URL inside each option; v2 has a resource object.
    resourceUrl: text(resource?.url) ?? text(accepts[0]?.resource),
    description: text(resource?.description) ?? text(accepts[0]?.description),
    serviceName: text(resource?.serviceName),
    options: accepts.map(toOption),
    extensions: isObject(obj.extensions) ? Object.keys(obj.extensions) : [],
    raw: obj,
  };
}

/** The challenge in a response: the base64 PAYMENT-REQUIRED header first, else a JSON body. Null when neither holds one. */
export function decodeChallenge(headers: Record<string, string>, body: string): Challenge | null {
  const header = headers["payment-required"];
  if (header) {
    try {
      const parsed: unknown = JSON.parse(Buffer.from(header, "base64").toString("utf8"));
      if (isObject(parsed)) {
        const c = fromObject(parsed, "PAYMENT-REQUIRED header");
        if (c) return c;
      }
    } catch {
      // fall through to the body
    }
  }
  const trimmed = body.trim();
  if (trimmed.startsWith("{")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (isObject(parsed)) return fromObject(parsed, "JSON body");
    } catch {
      return null;
    }
  }
  return null;
}

// ------------------------------------------------------------------ checks

export type CheckStatus = "pass" | "warn" | "fail";

export interface Check {
  id: string;
  status: CheckStatus;
  title: string;
  detail: string;
  /** Slug of the x402 glossary term that explains this check. */
  term: string;
}

const KNOWN_SCHEMES = new Set(["exact", "upto", "batch-settlement", "auth-capture"]);
const CAIP2 = /^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$/;

/** Checks of a response against the x402 v2 specification (section 5.1). The wording says what was found, not what to do about it. */
export function runChecks(
  status: number,
  challenge: Challenge | null,
  requestedHost: string,
  headers?: Record<string, string>,
): Check[] {
  const checks: Check[] = [];
  const add = (id: string, st: CheckStatus, title: string, detail: string, term: string) =>
    checks.push({ id, status: st, title, detail, term });

  if (status === 402) {
    add("status", "pass", "Answers 402 Payment Required", "An unpaid request got the status code x402 uses to ask for payment.", "http-402-payment-required");
  } else {
    add("status", "fail", `Answered ${status || "nothing"}, not 402`, "An x402 endpoint answers an unpaid request with HTTP 402. This URL did not.", "http-402-payment-required");
  }
  if (!challenge) {
    add("challenge", "fail", "No payment challenge found", "Neither a PAYMENT-REQUIRED header nor a JSON body held a PaymentRequired object.", "payment-required");
    return checks;
  }
  add("challenge", "pass", `Payment challenge found in the ${challenge.source}`, "The response carries a PaymentRequired object.", "payment-required");

  if (challenge.version === 2) add("version", "pass", "x402 version 2", "x402Version is 2, the current protocol version.", "x402-version-2");
  else if (challenge.version === 1) add("version", "warn", "x402 version 1", "This server speaks the earlier protocol version. Networks are short names and prices are called maxAmountRequired.", "x402-version-2");
  else add("version", "fail", "No x402Version", "The challenge does not say which protocol version it uses.", "x402-version-2");

  if (challenge.options.length === 0) {
    add("accepts", "fail", "No payment options", "The accepts list is empty or missing, so a client has nothing to pay with.", "accepts");
    return checks;
  }
  add("accepts", "pass", `${challenge.options.length} payment option${challenge.options.length === 1 ? "" : "s"}`, "The accepts list names at least one way to pay.", "accepts");

  const problems = (pred: (o: PaymentOption) => boolean) => challenge.options.map((o, i) => (pred(o) ? i + 1 : 0)).filter(Boolean);
  const at = (idx: number[]) => `option${idx.length === 1 ? "" : "s"} ${idx.join(", ")}`;

  const noScheme = problems((o) => !o.scheme);
  const oddScheme = problems((o) => !!o.scheme && !KNOWN_SCHEMES.has(o.scheme));
  if (noScheme.length) add("scheme", "fail", "Missing scheme", `No scheme in ${at(noScheme)}.`, "scheme");
  else if (oddScheme.length) add("scheme", "warn", "Scheme not named in the spec", `${at(oddScheme)} use a scheme this inspector does not know. The spec names exact, upto, batch-settlement and auth-capture.`, "scheme");
  else add("scheme", "pass", "Scheme is one the spec names", `Every option uses ${[...new Set(challenge.options.map((o) => o.scheme))].join(", ")}.`, "scheme");

  const noNetwork = problems((o) => !o.network);
  const shortName = problems((o) => !!o.network && !CAIP2.test(o.network) && resolveNetwork(o.network) !== o.network);
  const badNetwork = problems((o) => !!o.network && !CAIP2.test(o.network) && resolveNetwork(o.network) === o.network);
  if (noNetwork.length) add("network", "fail", "Missing network", `No network in ${at(noNetwork)}.`, "caip-2");
  else if (badNetwork.length) add("network", "fail", "Network is not a CAIP-2 id", `${at(badNetwork)}: v2 writes networks as namespace:reference, for example eip155:8453.`, "caip-2");
  else if (shortName.length) add("network", "warn", "Network uses the v1 short name", `${at(shortName)}: a v2 challenge writes the network as a CAIP-2 id.`, "caip-2");
  else add("network", "pass", "Networks are CAIP-2 ids", challenge.options.map((o) => o.networkLabel ?? o.network).join(", ") + ".", "caip-2");

  const badAmount = problems((o) => !o.amount || !/^[1-9]\d*$/.test(o.amount));
  if (badAmount.length) add("amount", "fail", "Amount is not a positive whole number", `${at(badAmount)}: the amount must be a whole number of atomic units, written as a string.`, "amount");
  else add("amount", "pass", "Amount is a whole number of atomic units", "Every option states a positive integer amount.", "atomic-units");

  const badPayTo = problems((o) => !o.payTo || !(isEvmAddress(o.payTo) || isBase58Address(o.payTo)));
  if (badPayTo.length) add("payto", "fail", "payTo is not a wallet address", `${at(badPayTo)}: expected an EVM address (0x plus 40 hex characters) or a Solana-style base58 address.`, "pay-to");
  else add("payto", "pass", "payTo is a wallet address", [...new Set(challenge.options.map((o) => o.payTo))].length === 1 ? "All options pay the same wallet." : "Options pay more than one wallet.", "pay-to");

  const noAsset = problems((o) => !o.asset);
  if (noAsset.length) add("asset", "fail", "Missing asset", `No asset in ${at(noAsset)}.`, "asset");
  else {
    const unknown = problems((o) => !o.assetSymbol);
    add("asset", unknown.length ? "warn" : "pass", unknown.length ? "Asset not recognized as USDC" : "Asset is USDC", unknown.length ? `${at(unknown)} use an asset this inspector does not recognize. That is not an error; the price is shown in atomic units.` : "Every option is Circle's USDC on its network.", "asset");
  }

  if (challenge.version === 2) {
    const noTimeout = problems((o) => o.maxTimeoutSeconds === null);
    if (noTimeout.length) add("timeout", "fail", "Missing maxTimeoutSeconds", `No maxTimeoutSeconds in ${at(noTimeout)}; v2 requires it.`, "max-timeout-seconds");
    else add("timeout", "pass", "maxTimeoutSeconds present", "Every option says how long a payment may take.", "max-timeout-seconds");
    if (!challenge.resourceUrl) add("resource", "fail", "Missing resource URL", "A v2 challenge carries a resource object with the URL being sold.", "resource-info");
  }

  if (challenge.resourceUrl) {
    let host = "";
    try {
      host = new URL(challenge.resourceUrl).hostname;
    } catch {
      /* shown below */
    }
    if (!host) add("resource", "warn", "Resource URL does not parse", challenge.resourceUrl, "resource-info");
    else if (host.toLowerCase() !== requestedHost.toLowerCase()) add("resource", "warn", "Resource URL names a different host", `You inspected ${requestedHost}; the challenge says ${host}. That is allowed (gateways do it) but worth knowing.`, "resource-info");
    else add("resource", "pass", "Resource URL matches the host", `The challenge describes ${host}.`, "resource-info");
  }

  if (headers && challenge.source === "PAYMENT-REQUIRED header") {
    const c = corsCheck(headers);
    add("cors", c.status, c.title, c.detail, "payment-required-header");
  }
  return checks;
}

/**
 * Whether a script in a web page on another origin can read the PAYMENT-REQUIRED header. Under the Fetch standard a
 * cross-origin response is readable only with Access-Control-Allow-Origin, and a header outside the CORS-safelisted
 * response headers is visible to the script only when Access-Control-Expose-Headers names it (or is "*" on a request
 * without credentials). Server-side agents are not affected; only browser clients are.
 */
export function corsCheck(headers: Record<string, string>): { status: CheckStatus; title: string; detail: string } {
  const allow = (headers["access-control-allow-origin"] ?? "").trim();
  const expose = (headers["access-control-expose-headers"] ?? "")
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  if (!allow) {
    return {
      status: "warn",
      title: "Browser clients cannot read the challenge",
      detail: "No Access-Control-Allow-Origin header, so a web page on another site cannot read this response. Server-side agents are not affected.",
    };
  }
  if (expose.includes("payment-required") || expose.includes("*")) {
    return {
      status: "pass",
      title: "PAYMENT-REQUIRED is exposed to browser clients",
      detail: `Access-Control-Allow-Origin is ${allow} and Access-Control-Expose-Headers names the header${expose.includes("*") && !expose.includes("payment-required") ? " through * (which does not apply to requests sent with credentials)" : ""}.`,
    };
  }
  return {
    status: "warn",
    title: "PAYMENT-REQUIRED is hidden from browser clients",
    detail: "The response allows cross-origin reads but Access-Control-Expose-Headers does not name PAYMENT-REQUIRED, so a script in a web page sees the 402 without the challenge. Server-side agents are not affected.",
  };
}

/** The overall verdict from the checks. */
export function verdict(checks: Check[]): "pass" | "warn" | "fail" {
  if (checks.some((c) => c.status === "fail")) return "fail";
  if (checks.some((c) => c.status === "warn")) return "warn";
  return "pass";
}

// ------------------------------------------------------------------ one inspection

/** Response headers worth showing a visitor; everything else (cookies included) is left out. */
const SHOWN_HEADERS = [
  "content-type",
  "payment-required",
  "access-control-allow-origin",
  "access-control-expose-headers",
  "cache-control",
  "server",
  "www-authenticate",
];

export type InspectResult =
  | { ok: false; error: string }
  | {
      ok: true;
      url: string;
      status: number;
      ms: number;
      truncated: boolean;
      headers: Record<string, string>;
      challenge: Omit<Challenge, "raw"> | null;
      raw: unknown;
      checks: Check[];
      verdict: "pass" | "warn" | "fail";
      inspectedAt: string;
    };

/** Validate, fetch once, decode and check. `fetcher` is swappable for tests. */
export async function inspectUrl(input: unknown, fetcher: (url: URL) => Promise<Fetched> = fetchOnce): Promise<InspectResult> {
  const target = parseTarget(input);
  if (!target.ok) return { ok: false, error: target.error };
  let res: Fetched;
  try {
    res = await fetcher(target.url);
  } catch (error) {
    return { ok: false, error: describeFetchError(error) };
  }
  const challenge = decodeChallenge(res.headers, res.body);
  const checks = runChecks(res.status, challenge, target.url.hostname.replace(/^\[|\]$/g, ""), res.headers);
  const headers: Record<string, string> = {};
  for (const name of SHOWN_HEADERS) if (res.headers[name] !== undefined) headers[name] = res.headers[name]!.slice(0, 4096);
  let shown: Omit<Challenge, "raw"> | null = null;
  if (challenge) {
    const { raw: _raw, ...rest } = challenge;
    shown = rest;
  }
  return {
    ok: true,
    url: target.url.toString(),
    status: res.status,
    ms: res.ms,
    truncated: res.truncated,
    headers,
    challenge: shown,
    raw: challenge?.raw ?? null,
    checks,
    verdict: verdict(checks),
    inspectedAt: new Date().toISOString(),
  };
}
