import { describe, expect, it } from "vitest";
import {
  corsCheck,
  decodeChallenge,
  formatSixDecimals,
  inspectUrl,
  isBlockedAddress,
  parseTarget,
  runChecks,
  type Fetched,
} from "../src/inspect.ts";

const PAY_TO = "0x1111111111111111111111111111111111111111";
const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

function v2(overrides: Record<string, unknown> = {}) {
  return {
    x402Version: 2,
    resource: { url: "https://api.example.com/paid", description: "A paid thing" },
    accepts: [{ scheme: "exact", network: "eip155:8453", amount: "10000", asset: USDC_BASE, payTo: PAY_TO, maxTimeoutSeconds: 60 }],
    ...overrides,
  };
}
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64");
const fetched = (status: number, headers: Record<string, string>, body = ""): Fetched => ({ status, headers, body, truncated: false, ms: 5 });

describe("isBlockedAddress", () => {
  it("refuses private, loopback, link-local, CGNAT, multicast and mapped addresses", () => {
    for (const a of ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "::", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "::ffff:7f00:1", "64:ff9b::a00:1", "not-an-ip"]) {
      expect(isBlockedAddress(a), a).toBe(true);
    }
  });
  it("allows public addresses", () => {
    for (const a of ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"]) expect(isBlockedAddress(a), a).toBe(false);
  });
});

describe("parseTarget", () => {
  it("adds https to a bare host and accepts a normal URL", () => {
    const r = parseTarget("api.example.com/paid?x=1");
    expect(r.ok && r.url.toString()).toBe("https://api.example.com/paid?x=1");
  });
  it("refuses http, other ports, credentials, private IPs and internal names", () => {
    for (const u of ["http://example.com", "https://example.com:8443/", "https://u:p@example.com/", "https://127.0.0.1/", "https://[::1]/", "https://localhost/", "https://printer.local/", "https://intranet/", "", 42]) {
      expect(parseTarget(u).ok, String(u)).toBe(false);
    }
  });
});

describe("formatSixDecimals", () => {
  it("formats atomic USDC units", () => {
    expect(formatSixDecimals("10000")).toBe("0.01");
    expect(formatSixDecimals("1000000")).toBe("1");
    expect(formatSixDecimals("1234567")).toBe("1.234567");
    expect(formatSixDecimals("abc")).toBeNull();
  });
});

describe("decodeChallenge", () => {
  it("reads the base64 PAYMENT-REQUIRED header first", () => {
    const c = decodeChallenge({ "payment-required": b64(v2()) }, "");
    expect(c?.source).toBe("PAYMENT-REQUIRED header");
    expect(c?.version).toBe(2);
    expect(c?.options[0]?.price).toBe("0.01");
  });
  it("falls back to a v1 JSON body", () => {
    const body = JSON.stringify({ x402Version: 1, accepts: [{ scheme: "exact", network: "base", maxAmountRequired: "5000", asset: USDC_BASE, payTo: PAY_TO, resource: "https://api.example.com/x" }] });
    const c = decodeChallenge({}, body);
    expect(c?.source).toBe("JSON body");
    expect(c?.options[0]?.amount).toBe("5000");
    expect(c?.resourceUrl).toBe("https://api.example.com/x");
  });
  it("returns null for a body without a challenge", () => {
    expect(decodeChallenge({}, "<html>")).toBeNull();
    expect(decodeChallenge({}, '{"hello":1}')).toBeNull();
  });
});

describe("runChecks", () => {
  it("passes a well-formed v2 challenge", () => {
    const c = decodeChallenge({ "payment-required": b64(v2()) }, "");
    const checks = runChecks(402, c, "api.example.com", { "access-control-allow-origin": "*", "access-control-expose-headers": "PAYMENT-REQUIRED" });
    expect(checks.filter((x) => x.status !== "pass")).toEqual([]);
    expect(checks.map((x) => x.id)).toContain("cors");
  });
  it("fails a non-402 answer with no challenge", () => {
    const checks = runChecks(200, null, "api.example.com");
    expect(checks.map((x) => [x.id, x.status])).toEqual([["status", "fail"], ["challenge", "fail"]]);
  });
  it("flags bad fields", () => {
    const c = decodeChallenge({ "payment-required": b64(v2({ accepts: [{ scheme: "exact", network: "base", amount: "0.01", asset: USDC_BASE, payTo: "nope" }] })) }, "");
    const by = Object.fromEntries(runChecks(402, c, "api.example.com").map((x) => [x.id, x.status]));
    expect(by.network).toBe("warn");
    expect(by.amount).toBe("fail");
    expect(by.payto).toBe("fail");
    expect(by.timeout).toBe("fail");
  });
  it("notes a resource URL on another host", () => {
    const c = decodeChallenge({ "payment-required": b64(v2()) }, "");
    const r = runChecks(402, c, "gateway.example.net").find((x) => x.id === "resource");
    expect(r?.status).toBe("warn");
  });
  it("links every check to a glossary term", () => {
    const c = decodeChallenge({ "payment-required": b64(v2()) }, "");
    for (const x of runChecks(402, c, "api.example.com", {})) expect(x.term).toMatch(/^[a-z0-9-]+$/);
  });
});

describe("corsCheck", () => {
  it("warns with no allow-origin, warns when the header is not exposed, passes when it is", () => {
    expect(corsCheck({}).status).toBe("warn");
    expect(corsCheck({ "access-control-allow-origin": "*" }).status).toBe("warn");
    expect(corsCheck({ "access-control-allow-origin": "*", "access-control-expose-headers": "X-Other, Payment-Required" }).status).toBe("pass");
    expect(corsCheck({ "access-control-allow-origin": "*", "access-control-expose-headers": "*" }).status).toBe("pass");
  });
});

describe("inspectUrl", () => {
  it("returns the verdict and only the allowed headers", async () => {
    const r = await inspectUrl("https://api.example.com/paid", async () =>
      fetched(402, { "payment-required": b64(v2()), "set-cookie": "secret=1", "access-control-allow-origin": "*", "access-control-expose-headers": "PAYMENT-REQUIRED" }),
    );
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.verdict).toBe("pass");
    expect(r.headers["set-cookie"]).toBeUndefined();
    expect(r.challenge?.options).toHaveLength(1);
  });
  it("refuses a bad URL without fetching", async () => {
    let called = false;
    const r = await inspectUrl("http://example.com", async () => {
      called = true;
      return fetched(402, {});
    });
    expect(r.ok).toBe(false);
    expect(called).toBe(false);
  });
  it("turns a blocked-address error into plain English", async () => {
    const r = await inspectUrl("https://evil.example.com", async () => {
      throw Object.assign(new Error("x"), { code: "EBLOCKEDADDR" });
    });
    expect(r).toEqual({ ok: false, error: "That host resolves only to non-public addresses, so it was not contacted." });
  });
});

