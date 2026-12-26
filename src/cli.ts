#!/usr/bin/env node
import { inspectUrl } from "./inspect.ts";
import { checkReceipt } from "./receipt.ts";
import { scoreAnswer } from "./score.ts";

const [command, url] = process.argv.slice(2);
if (!url || (command !== "check" && command !== "receipt")) {
  console.log("Usage:\n  node src/cli.ts check <https URL>     ask a seller for its price, without paying, and score the answer\n  node src/cli.ts receipt <https URL>   fetch the signed Index receipt for a listed seller and verify the signature");
  process.exitCode = 2;
} else if (command === "check") {
  const r = await inspectUrl(url);
  if (!r.ok) {
    console.error(r.error);
    process.exitCode = 1;
  } else {
    const s = scoreAnswer(r.status, r.challenge);
    console.log(JSON.stringify({ url: r.url, status: r.status, verdict: r.verdict, score: `${s.score} of ${s.outOf}`, parts: s.parts, checks: r.checks.map((c) => `${c.status}: ${c.title}`), inspectedAt: r.inspectedAt }, null, 2));
  }
} else {
  try {
    const r = await checkReceipt(url);
    console.log(JSON.stringify(r, null, 2));
    if (!r.valid) process.exitCode = 1;
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
