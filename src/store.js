// Local history in IndexedDB. Holds details about requests, never their secret values.
export const KEEP_DAYS = 7;
const MAX_EVENTS = 20000;
let opening;

function open() {
  return (opening ||= new Promise((ok, no) => {
    const r = indexedDB.open("trust-lens", 1);
    r.onupgradeneeded = () => {
      r.result.createObjectStore("events", { keyPath: "id", autoIncrement: true }).createIndex("t", "t");
      r.result.createObjectStore("findings", { keyPath: "key" });
    };
    r.onsuccess = () => ok(r.result);
    r.onerror = () => { opening = null; no(r.error); };
  }));
}

async function tx(stores, mode, work) {
  const db = await open();
  return new Promise((ok, no) => {
    const t = db.transaction(stores, mode);
    let out;
    t.oncomplete = () => ok(typeof out === "function" ? out() : out);
    t.onerror = t.onabort = () => no(t.error);
    out = work(t);
  });
}

// Returns the keys of findings that were not known before.
export function save(events, findings) {
  return tx(["events", "findings"], "readwrite", (t) => {
    const ev = t.objectStore("events"), fi = t.objectStore("findings"), fresh = [];
    for (const e of events) ev.add(e);
    for (const f of findings) {
      const g = fi.get(f.key);
      g.onsuccess = () => {
        const old = g.result;
        if (!old) fresh.push(f.key);
        fi.put({ ...f, first: old?.first ?? f.t, count: (old?.count || 0) + 1, dismissed: old?.dismissed || false });
      };
    }
    return () => fresh;
  });
}

export function prune(now = Date.now()) {
  const before = now - KEEP_DAYS * 864e5;
  return tx(["events", "findings"], "readwrite", (t) => {
    const ev = t.objectStore("events");
    const drop = (range, limit = Infinity) => {
      ev.index("t").openCursor(range).onsuccess = (e) => {
        const c = e.target.result;
        if (c && limit-- > 0) { c.delete(); c.continue(); }
      };
    };
    drop(IDBKeyRange.upperBound(before));
    const n = ev.count();
    n.onsuccess = () => { if (n.result > MAX_EVENTS) drop(null, n.result - MAX_EVENTS); };
    t.objectStore("findings").openCursor().onsuccess = (e) => {
      const c = e.target.result;
      if (c) { if (c.value.t < before) c.delete(); c.continue(); }
    };
  });
}

export const eventsSince = (since) => tx(["events"], "readonly", (t) => {
  const r = t.objectStore("events").index("t").getAll(IDBKeyRange.lowerBound(since));
  return () => r.result;
});
export const allFindings = () => tx(["findings"], "readonly", (t) => {
  const r = t.objectStore("findings").getAll();
  return () => r.result.sort((a, b) => b.t - a.t);
});
export const setDismissed = (key, dismissed) => tx(["findings"], "readwrite", (t) => {
  const s = t.objectStore("findings"), g = s.get(key);
  g.onsuccess = () => g.result && s.put({ ...g.result, dismissed });
});
export const clearAll = () => tx(["events", "findings"], "readwrite", (t) => {
  t.objectStore("events").clear(); t.objectStore("findings").clear();
});
