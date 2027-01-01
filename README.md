# Blood Oath

**PnL cards that can't lie.** Live at [bloodoath.pages.dev](https://bloodoath.pages.dev)

Solana runs on profit screenshots, and anybody can fake one. Blood Oath makes a card from a wallet and a coin, and the browser of whoever looks at it proves every trade against the block it landed in. Built on [Blood Client](https://bloodclient.app) for the first Blood Client Hackathon, January 2027.

## What it does

- **Check.** Paste a wallet, a trade or a card. Every transaction of the wallet's token accounts is read, closed accounts too, so a losing trade cannot be left out.
- **Seal.** Blood Client keeps its proofs for 20,000 slots, a little over an hour. Sealing keeps them for good, behind a short link and the code on the picture.
- **Put a wallet under oath.** Every coin trade it makes in the next eight days is sealed within minutes, good or bad.
- **Try to break it.** Change one digit of a real proof and watch your browser refuse it.
- **The small print.** Coins that were never bought, coins moved out, gaps in the record, bundles, the coin's own maker. A card with any serious one is never "Sworn".

## Why it needs Blood Client

Other RPCs answer, and you believe them. Blood Client hands out the shreds of the block with their Merkle path up to the leader's signature.

| Used | For |
| --- | --- |
| Transaction proofs, `/v1/proof/tx` | The proof behind every trade |
| [`packages/verify`](https://github.com/blood-client/blood-client/tree/main/packages/verify) | Checks them in the browser, copied unchanged to `src/vendor` |
| RPC | `getSignaturesForAddress`, `getTransaction`, `getTokenAccountsByOwner` |
| WebSocket | `logsSubscribe` tells an open card about the next trade |
| Market API | Coins, prices, the newest trades, bundles |

## What is proven, and what is not

| | |
| --- | --- |
| **Proven in the browser** | The transaction stands byte for byte in the block that this slot's leader signed, and the wallet signed it. |
| **Held against a second source** | How many coins and how much SOL moved. A block holds the order to trade, not its result. Blood Client's engine tells the result, PublicNode is asked for the same trade, and a card says so if they differ. |
| **Somebody's word** | The price of coins not sold yet. On a sealed card also the list of its trades, as the node gave it then. |

The leader of a slot is named by PublicNode, never by Blood Client. So neither can fool a reader alone. The archive is no authority either: our server fetches the proofs itself, takes none from visitors, and the browser checks whatever comes out of it again.

## How profit is reckoned

It is what the wallet's SOL, wrapped SOL and dollar stablecoins really did, with fees, tips and failed tries.

- Coins that were sent to the wallet, or lay there before the record begins, never count as profit.
- Coins that were sent away count as worth nothing.
- If a sale was paid to another account, or a coin was swapped for another coin, the card shows no figure and says why.

## Limits

- Trades older than a little over an hour that nobody sealed can be read, but not proven. Now and then the node also lacks a younger block. Both are marked "No proof left".
- A card reads the newest 120 transactions. Coins that a trading program holds for a wallet do not show up under that wallet.
- It cannot tell who owns a wallet.
- It runs on free plans: 12 wallets under oath, about 950 new seals a day, 250 of them for one wallet. Wallets that trade like machines are refused.

## Run it

Node.js 22.18 or newer.

```sh
npm install
npm test         # 23 tests. One flips digits all over a real mainnet proof.
npm run check
npx wrangler d1 execute bloodoath --local --file src/server/schema.sql
npm run dev
```

`node scripts/try.mjs <mint> 5` opens five live cases in the terminal.

## Where to look

| | |
| --- | --- |
| `src/lib/ledger.ts` | From transactions to a result. Pure, and the most tested part |
| `src/lib/proof.ts`, `case.ts` | Checks proofs, gathers the evidence, decides what a card may be called |
| `src/ui/rosette.ts` | The seal: each ring is drawn from the id of a trade's block |
| `src/server/` | The archive, and the clock that looks after wallets under oath |

MIT. `src/vendor` is by Blood Client, MIT as well.
