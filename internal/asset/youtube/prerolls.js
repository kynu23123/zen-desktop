(() => {
  "use strict";

  if (window.top !== window || location.hostname !== "www.youtube.com") return;

  const adLabels = [
    ".ytp-ad-text",
    ".ytp-ad-simple-ad-badge",
    ".ytp-ad-preview-container",
    ".ytp-ad-player-overlay",
    ".ytp-ad-player-overlay-layout",
  ].join(",");
  const skipButtons = [
    "button.ytp-skip-ad-button",
    "button.ytp-ad-skip-button",
    "button.ytp-ad-skip-button-modern",
    "[role=button].ytp-ad-skip-button",
  ].join(",");
  let active = null;
  let clicked = null;
  let rate = null;

  function restoreRate() {
    const saved = rate;
    rate = null;
    if (saved && saved.video.playbackRate === saved.applied) {
      try { saved.video.playbackRate = saved.previous; } catch { /* Media may already be detached. */ }
    }
  }

  function reset() {
    restoreRate();
    active = null;
    clicked = null;
  }

  function visible(element) {
    return element.getClientRects().length > 0 &&
      getComputedStyle(element).visibility !== "hidden";
  }

  function tick() {
    const player = location.pathname === "/watch" &&
      document.getElementById("movie_player");
    if (!player || !player.classList.contains("ad-showing")) {
      reset();
      return;
    }

    const skip = [...player.querySelectorAll(skipButtons)].find(button =>
      !button.disabled && button.getAttribute("aria-disabled") !== "true" &&
      visible(button)
    );
    if (skip && skip !== clicked) {
      restoreRate();
      clicked = skip;
      skip.click();
      return;
    }

    const video = player.querySelector("video.html5-main-video");
    const adLabel = [...player.querySelectorAll(adLabels)].some(visible);
    if (!video || !adLabel || !video.currentSrc || video.paused ||
        video.readyState < 2 || !Number.isFinite(video.duration) ||
        video.duration < 1 || video.duration > 180) {
      reset();
      return;
    }

    if (!active || active.video !== video || active.src !== video.currentSrc ||
        active.duration !== video.duration || video.currentTime + 1 < active.lastTime) {
      restoreRate();
      active = {
        video, src: video.currentSrc, duration: video.duration,
        lastTime: video.currentTime, samples: 1, attempted: false,
      };
      return;
    }

    active.lastTime = video.currentTime;
    if (++active.samples < 3 || video.seeking) return;

    // Seeking can discard the main video's buffer at the end of an ad.
    if (!rate && !active.attempted && video.duration - video.currentTime > 1) {
      active.attempted = true;
      const previous = video.playbackRate;
      try {
        video.playbackRate = 8;
        rate = { video, previous, applied: video.playbackRate };
      } catch {
        // Some platforms or player modes refuse changes to playback rate.
      }
    }
  }

  let timer = setInterval(tick, 180);
  window.addEventListener("pagehide", () => {
    clearInterval(timer);
    reset();
  });
  window.addEventListener("pageshow", event => {
    if (event.persisted) timer = setInterval(tick, 180);
  });
})();
