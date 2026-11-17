import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
function moduleFor(name, globals = {}) {
  const output = ts.transpileModule(fs.readFileSync(path.join(web, "src/lib", name + ".ts"), "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const exports = {};
  vm.runInNewContext(output, { exports, ...globals });
  return exports;
}
function setup(hidden = false) {
  let sequence = 0;
  const timers = new Map();
  const listeners = new Set();
  const document = {
    visibilityState: hidden ? "hidden" : "visible",
    addEventListener: (_, callback) => listeners.add(callback),
    removeEventListener: (_, callback) => listeners.delete(callback),
  };
  const { setVisibleInterval } = moduleFor("polling", {
    document,
    setTimeout: (callback) => {
      const id = ++sequence;
      timers.set(id, callback);
      return id;
    },
    clearTimeout: (id) => timers.delete(id),
  });
  return {
    setVisibleInterval,
    timers,
    listeners,
    visibility(hidden) {
      document.visibilityState = hidden ? "hidden" : "visible";
      for (const callback of listeners) callback();
    },
    tick() {
      const entries = [...timers];
      timers.clear();
      for (const [, callback] of entries) callback();
    },
  };
}
async function settle() {
  for (let i = 0; i < 8; i++) await Promise.resolve();
}
test("hidden tabs make no scheduled requests; returning refreshes immediately and cleanup stops work", async () => {
  const s = setup(true);
  let calls = 0;
  const stop = s.setVisibleInterval(() => {
    calls++;
  }, 5000);
  s.tick();
  await settle();
  assert.equal(calls, 0);
  assert.equal(s.timers.size, 0);
  s.visibility(false);
  await settle();
  assert.equal(calls, 1);
  assert.equal(s.timers.size, 1);
  s.visibility(true);
  assert.equal(s.timers.size, 0);
  s.visibility(false);
  await settle();
  assert.equal(calls, 2);
  stop();
  s.tick();
  s.visibility(false);
  await settle();
  assert.equal(calls, 2);
  assert.equal(s.listeners.size, 0);
  assert.equal(s.timers.size, 0);
});
test("a slow poll cannot overlap on timer or visibility changes; dispose while running cannot revive it", async () => {
  const s = setup();
  let calls = 0;
  let release;
  const stop = s.setVisibleInterval(() => {
    calls++;
    return new Promise((resolve) => {
      release = resolve;
    });
  }, 2000);
  s.tick();
  assert.equal(calls, 1);
  s.visibility(true);
  s.visibility(false);
  s.tick();
  assert.equal(calls, 1);
  release();
  await settle();
  assert.equal(s.timers.size, 1);
  s.tick();
  assert.equal(calls, 2);
  stop();
  release();
  await settle();
  assert.equal(s.timers.size, 0);
});
test("a failed background refresh retries on the next interval", async () => {
  const s = setup();
  let calls = 0;
  const stop = s.setVisibleInterval(async () => {
    if (++calls === 1) throw Error("temporary");
  }, 1000);
  s.tick();
  await settle();
  assert.equal(s.timers.size, 1);
  s.tick();
  await settle();
  assert.equal(calls, 2);
  stop();
});

test("the initial refresh uses the same overlap guard and hidden tabs defer it", async () => {
  const s = setup(true);
  let calls = 0, release;
  const stop = s.setVisibleInterval(() => {
    calls++;
    return new Promise(resolve => { release = resolve; });
  }, 1000, true);
  assert.equal(calls, 0);
  s.visibility(false);
  assert.equal(calls, 1);
  s.tick(); s.visibility(true); s.visibility(false);
  assert.equal(calls, 1);
  stop(); release();
  await settle();
  assert.equal(s.timers.size, 0);
});

test("batch decisions deduplicate, cap requests, retain partial failures, and continue after a failed batch", async () => {
  const { decideInBatches } = moduleFor("approval-batch");
  const ids = Array.from({length: 205}, (_, i) => i + 1);
  const batches = [];
  const result = await decideInBatches([...ids, 1], "allowed", async (batch, decision) => {
    batches.push([...batch]);
    assert.equal(decision, "allowed");
    if (batch[0] === 101) throw Error("temporary");
    return {results: batch.filter(id => id !== 205).map(id => ({id, ok: id !== 4, error: id === 4 ? "already decided" : undefined}))};
  });
  assert.deepEqual(batches.map(b => b.length), [100, 100, 5]);
  assert.equal(result.length, 205);
  assert.equal(result.filter(r => r.ok).length, 103);
  assert.equal(result.find(r => r.id === 4).error, "already decided");
  assert.equal(result.find(r => r.id === 101).error, "temporary");
  assert.equal(result.find(r => r.id === 205).ok, false);
});
