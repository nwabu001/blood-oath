import "./app.css";
import { isAddress } from "../lib/solana.ts";
import { casePage, trouble } from "./case.ts";
import { main, nextPage } from "./dom.ts";
import { home } from "./home.ts";
import { how } from "./how.ts";
import { walletPage } from "./wallet.ts";

function show(): void {
  const leave = nextPage();
  const [page, one = "", two = ""] = location.pathname.split("/").filter(Boolean);
  document.title = "Blood Oath: PnL cards that can't lie";
  if (!page) home(leave);
  else if (page === "how") how();
  else if (page === "w") void walletPage(leave, one);
  else if (page === "s" && /^\w{6,16}$/.test(one)) void casePage(leave, { id: one });
  else if (page === "c" && isAddress(one) && isAddress(two)) void casePage(leave, { wallet: one, mint: two });
  else trouble("There is nothing here", "Check the link, or paste a wallet on the front page.");
}

addEventListener("popstate", () => {
  show();
  scrollTo(0, 0);
  main().focus({ preventScroll: true });
});
addEventListener("click", (event) => {
  const link = (event.target as Element).closest("a");
  if (!link?.href || link.target || link.origin !== location.origin || event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  history.pushState(null, "", link.href);
  dispatchEvent(new PopStateEvent("popstate"));
});
show();
