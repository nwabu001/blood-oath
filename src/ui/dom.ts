export const main = () => document.getElementById("main")!;
export const $ = <T extends Element = HTMLElement>(selector: string, root: ParentNode = document) => root.querySelector<T>(selector)!;

let timer = 0;
export function toast(text: string): void {
  const box = $("#toast");
  box.textContent = text;
  box.classList.add("is-on");
  clearTimeout(timer);
  timer = window.setTimeout(() => box.classList.remove("is-on"), 4500);
}

/** Every page gets a signal that ends when somebody leaves it, so that nothing late writes into the next one. */
let leaving = new AbortController();
export function nextPage(): AbortSignal {
  leaving.abort();
  leaving = new AbortController();
  return leaving.signal;
}
export function go(path: string): void {
  history.pushState(null, "", path);
  dispatchEvent(new PopStateEvent("popstate"));
}
export async function post<T>(path: string, body: unknown): Promise<T> {
  const response = await fetch(path, { method: "POST", body: JSON.stringify(body), signal: AbortSignal.timeout(40_000) });
  const answer = (await response.json().catch(() => ({}))) as T & { error?: string };
  if (!response.ok) throw Object.assign(new Error(answer.error ?? "That did not work. Please try again."), { status: response.status });
  return answer;
}
