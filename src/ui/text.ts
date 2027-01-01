export const esc = (text: string) => text.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
export const short = (address: string) => `${address.slice(0, 4)}…${address.slice(-4)}`;

/** A figure as short as it can be without telling something else. */
export function amount(value: number): string {
  const size = Math.abs(value);
  if (size >= 1e9) return `${(value / 1e9).toFixed(2)}B`;
  if (size >= 1e6) return `${(value / 1e6).toFixed(2)}M`;
  if (size >= 1e4) return `${(value / 1e3).toFixed(1)}K`;
  if (size >= 100) return value.toFixed(0);
  if (size >= 1) return value.toFixed(2);
  return size === 0 ? "0" : size < 0.0001 ? "under 0.0001" : value.toFixed(4);
}
export const signed = (value: number, digits: number, write: (value: number) => string = (v) => Number(v.toFixed(digits)).toLocaleString("en-US", { minimumFractionDigits: digits })) =>
  `${value < 0 ? "−" : "+"}${write(Math.abs(value))}`;
export const when = (ms: number) => new Date(ms).toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", timeZone: "UTC" }).replace(",", "") + " UTC";
export function ago(seconds: number): string {
  const s = Math.max(0, Date.now() / 1000 - seconds);
  return s < 60 ? "just now" : s < 3600 ? `${Math.floor(s / 60)} min ago` : s < 86_400 ? `${Math.floor(s / 3600)} h ago` : `${Math.floor(s / 86_400)} d ago`;
}
