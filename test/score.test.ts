import { describe, expect, it } from "vitest";
import { decodeChallenge } from "../src/inspect.ts";
import { scoreAnswer } from "../src/score.ts";

const offer = { scheme: "exact", network: "eip155:8453", amount: "10000", asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", payTo: "0x1111111111111111111111111111111111111111" };
const answer = (o: Record<string, unknown> = {}) => decodeChallenge({}, JSON.stringify({ x402Version: 2, accepts: [offer], extensions: { bazaar: {} }, ...o }));

describe("scoreAnswer", () => {
  it("gives full marks to a complete answer that matches its listing", () => {
    expect(scoreAnswer(402, answer(), offer)).toMatchObject({ score: 100, outOf: 100, grade: "A" });
  });
  it("gives no letter grade when there is no listing to compare", () => {
    expect(scoreAnswer(402, answer())).toMatchObject({ score: 90, outOf: 90, grade: null });
  });
  it("scores zero without a valid 402", () => {
    expect(scoreAnswer(200, answer(), offer)).toMatchObject({ score: 0, grade: "F" });
    expect(scoreAnswer(402, null, offer)).toMatchObject({ score: 0, grade: "F" });
    expect(scoreAnswer(402, answer({ accepts: [] }), offer)).toMatchObject({ score: 0, grade: "F" });
  });
  it("caps version 1 at 85 and loses points for a different wallet or a bad price", () => {
    expect(scoreAnswer(402, answer({ x402Version: 1 }), offer).score).toBe(85);
    expect(scoreAnswer(402, answer(), { ...offer, payTo: "0x2222222222222222222222222222222222222222" }).score).toBe(90);
    expect(scoreAnswer(402, answer({ accepts: [{ ...offer, amount: "0" }] }), offer).score).toBe(90);
  });
});
