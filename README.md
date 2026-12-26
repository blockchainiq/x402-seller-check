# x402 seller check

AI agents now buy data and services from strangers over [x402](https://www.x402.org). This tool answers one question before any money moves: **does this seller answer the way the standard says it should?**

It is the open part of the free [Blockchain IQ x402 Conformance Index](https://www.blockchainiq.co/x402/index), which checks listed sellers every day.

## Try it

Needs Node 22.18 or later.

```
npm install
node src/cli.ts check https://www.blockchainiq.co/api/x402/v1/brief
node src/cli.ts receipt https://www.blockchainiq.co/api/x402/v1/brief
```

1. `check` sends one unpaid request, reads the price quote that comes back and scores it.
2. `receipt` fetches the signed result of our own daily check of a listed seller, then verifies the signature against our published key.

## How the score works

| Check | Points |
| --- | --- |
| Answers with a valid HTTP 402 and at least one payment option (without it, the score is 0) | 30 |
| Uses x402 version 2 | 15 |
| The first payment option has a valid scheme, network, asset and wallet | 20 |
| The live offer matches the seller's directory listing | 10 |
| Describes its input or output | 15 |
| The price can be read | 10 |

A is 90 or more, B 75, C 60, D 40, otherwise F. The command line has no listing to compare with, so it scores out of 90 and gives no letter. Pass a listing to `scoreAnswer` for the full score.

## What it does not do

1. It never pays, signs or holds a wallet.
2. **A good score does not mean the seller delivers what it sells.** Paying a seller and proving what arrived is the next stage, and it is not in this repository yet.
3. It is not a rating of any seller's business and it is not investment advice.

## Safety

The checker only makes https requests on port 443. It refuses private and reserved addresses when it connects, does not follow redirects, and limits time and size.

## License

MIT for the code in this repository. Blockchain IQ data and research are not covered by it.
