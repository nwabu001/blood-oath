import { watch, type Env } from "./archive.ts";

type State = { storage: { getAlarm(): Promise<number | null>; setAlarm(at: number): Promise<void> } };
const EVERY_MS = 180_000;

/** An alarm clock that winds itself up as long as a wallet is under oath. It sleeps, and costs nothing, when none is. */
export class Watcher {
  state: State;
  env: Env;
  constructor(state: State, env: Env) {
    this.state = state;
    this.env = env;
  }

  async fetch(): Promise<Response> {
    const at = await this.state.storage.getAlarm();
    // An alarm that is long overdue has been lost.
    if (at === null || at < Date.now() - EVERY_MS) await this.state.storage.setAlarm(Date.now() + 1000);
    return new Response("awake");
  }

  async alarm(): Promise<void> {
    // First wind it up: whatever goes wrong below, there is a next time.
    await this.state.storage.setAlarm(Date.now() + EVERY_MS);
    const done = await watch(this.env);
    console.log(JSON.stringify(done));
    if (!done.active) await (this.state.storage as unknown as { deleteAlarm(): Promise<void> }).deleteAlarm();
  }
}

export default { fetch: () => new Response(null, { status: 404 }) };
