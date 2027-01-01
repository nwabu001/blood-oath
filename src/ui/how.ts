import { main } from "./dom.ts";

export function how(): void {
  document.title = "What is proven | Blood Oath";
  main().innerHTML = `
<article class="wrap text">
  <h1>What is proven, and what is not</h1>
  <p class="lead">A card is worth as much as its weakest part. So here is each part.</p>
  <h2>Proven in your browser</h2>
  <p>For every trade your browser gets pieces of the block itself from Blood Client. It hashes them up to the root that the leader of the block signed, and checks that signature. Then it reads the transaction out of those pieces and checks the trader's own signature on it.</p>
  <p>Who was to make that block comes from PublicNode, not from Blood Client. So neither of them can fool you alone.</p>
  <h2>Told, and held against a second source</h2>
  <p>A block holds the order to trade, not how it ended. How many coins and how much SOL moved is what Blood Client reckoned when it ran the transaction. Your browser asks PublicNode for the same trade and tells you if the amounts differ, or if nobody else had them.</p>
  <h2>Our word</h2>
  <p>The price of coins that are not sold yet, and on a sealed card the list of its trades, as the node gave it at that moment.</p>
  <h2>How the profit is reckoned</h2>
  <p>We count what the wallet's SOL really did: fees, tips and failed tries included. Coins that were sent to the wallet never count as profit. Coins that were sent away count as worth nothing. That makes our figure lower than most screenshots, on purpose.</p>
  <h2>Why seal a card</h2>
  <p>Blood Client keeps its proofs for a little over an hour. Sealing puts them in our archive. The archive needs no trust either: your browser checks what comes out of it the same way, and a changed digit breaks it.</p>
  <h2>What a card cannot tell</h2>
  <p>Whose wallet it is, or whether the same person lost more with another one. An oath helps with the first step: it follows one wallet from a day on, and keeps its losses too.</p>
  <p><a class="button" href="/">Check a wallet</a></p>
</article>`;
}
