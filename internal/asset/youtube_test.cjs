const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const source = fs.readFileSync(path.join(__dirname, "youtube", "prerolls.js"), "utf8");
const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, "youtube", "manifest.json"), "utf8"));

function fixture({ ad = true, label = true, skip = null, host = "www.youtube.com" } = {}) {
  let tick;
  const events = {};
  const state = { ad, label };
  const video = {
    currentSrc: "blob:fixture", currentTime: 0.5, duration: 15, readyState: 4,
    playbackRate: 1.25, paused: false, seeking: false,
  };
  const labelNode = { getClientRects: () => [1] };
  const player = {
    classList: { contains: () => state.ad },
    querySelector: () => video,
    querySelectorAll: selectors => selectors.includes("skip") ?
      (skip ? [skip] : []) : (state.label ? [labelNode] : []),
  };
  const window = { addEventListener: (name, fn) => { events[name] = fn; } };
  window.top = window;
  const location = { hostname: host, pathname: "/watch" };
  vm.runInNewContext(source, {
    window, location,
    document: { getElementById: () => player },
    getComputedStyle: () => ({ visibility: "visible" }),
    setInterval: fn => { tick = fn; return 1; },
    clearInterval: () => { tick = undefined; },
  });
  return { state, video, location, events, run: () => tick?.() };
}

test("the companion only runs on the exact YouTube host and asks for no extra permissions", () => {
  assert.deepEqual(manifest.content_scripts[0].matches, ["https://www.youtube.com/*"]);
  assert.equal(manifest.permissions, undefined);
  const t = fixture({ host: "www.youtube.com.example.test" });
  for (let n = 0; n < 4; n++) t.run();
  assert.equal(t.video.playbackRate, 1.25);
});

test("does not touch normal playback or ads without a visible label", () => {
  for (const options of [{ ad: false }, { label: false }]) {
    const t = fixture(options);
    for (let n = 0; n < 4; n++) t.run();
    assert.equal(t.video.playbackRate, 1.25);
    assert.equal(t.video.currentTime, 0.5);
  }
});

test("speeds up a confirmed ad and restores normal playback without seeking", () => {
  const t = fixture();
  for (let n = 0; n < 3; n++) t.run();
  assert.equal(t.video.playbackRate, 8);
  assert.equal(t.video.currentTime, 0.5);
  t.state.ad = false;
  t.run();
  assert.equal(t.video.playbackRate, 1.25);
});

test("restores playback on navigation even while an ad marker remains", () => {
  const t = fixture();
  for (let n = 0; n < 3; n++) t.run();
  t.location.pathname = "/feed/subscriptions";
  t.run();
  assert.equal(t.video.playbackRate, 1.25);
});

test("clicks an available Skip button once for the confirmed ad", () => {
  let clicks = 0;
  const skip = { getClientRects: () => [1], getAttribute: () => null, click: () => { clicks++; } };
  const t = fixture({ skip });
  t.run(); t.run();
  assert.equal(clicks, 1);
  assert.equal(t.video.playbackRate, 1.25);
});
