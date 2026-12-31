// The one timer of every page that polls. No page writes its own setInterval
// for a request: a tab left open in the background kept asking the daemon for
// as long as the browser ran.
//
//   const auto = autoRefresh(loadAll, 10000);
//   auto.start();        // the first run is one interval from now
//   auto.start(30000);   // again, with another interval
//   auto.stop();
//
// While the page is hidden nothing is asked. Shown again, it refreshes at once
// when a refresh was due meanwhile; else the interval goes on where it was. A
// refresh that is still running is not started a second time, unless it has
// been running for so long that it is taken for lost.

const LOST_AFTER_MS = 60000;

export function autoRefresh(run, everyMs, env = {}) {
  const doc = env.document || globalThis.document;
  // Monotonic: a clock set back must not put the next refresh hours away.
  const now = env.now || (() => performance.now());
  const later = env.setTimeout || ((fn, ms) => globalThis.setTimeout(fn, ms));
  const cancel = env.clearTimeout || ((id) => globalThis.clearTimeout(id));

  let every = everyMs;
  let on = false;
  let timer = null;
  let last = 0;       // when the interval began
  let running = null; // { since } of the refresh under way

  function disarm() {
    if (timer !== null) cancel(timer);
    timer = null;
  }
  function arm() {
    disarm();
    if (on && !doc.hidden) timer = later(tick, Math.max(0, last + every - now()));
  }
  function tick() {
    timer = null;
    last = now();
    if (!running || last - running.since > Math.max(LOST_AFTER_MS, 3 * every)) refresh();
    arm();
  }
  async function refresh() {
    const mine = { since: now() };
    running = mine;
    try {
      await run();
    } catch (err) {
      console.error("[cfm-admin] auto refresh failed", err);
    } finally {
      if (running === mine) running = null;
    }
  }

  return {
    get on() { return on; },
    start(ms) {
      if (ms > 0) every = ms;
      if (!on) doc.addEventListener("visibilitychange", arm);
      on = true;
      last = now();
      arm();
    },
    stop() {
      on = false;
      doc.removeEventListener("visibilitychange", arm);
      disarm();
    },
  };
}
