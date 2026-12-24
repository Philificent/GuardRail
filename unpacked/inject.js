(function () {
  const state = { jsKillswitchEnabled: true };
  // Many pages register the same hook (every script, every carousel).
  // Without dedup the log and notifications flood. Report each distinct
  // signature once per 30s; the suppression below still applies to every call.
  const lastReported = new Map();
  const report = (payload) => {
    const signature = `${payload.kind}:${payload.note || payload.target || ""}:${payload.desc || ""}`;
    const now = Date.now();
    if (now - (lastReported.get(signature) || 0) < 30000) {
      return;
    }
    lastReported.set(signature, now);
    if (lastReported.size > 100) {
      for (const [key, time] of lastReported) {
        if (now - time > 60000) {
          lastReported.delete(key);
        }
      }
    }
    window.postMessage({ type: "GUARDRAIL_JS_EVENT", ...payload }, window.location.origin);
  };

  window.addEventListener("message", (event) => {
    if (event.source !== window || event.origin !== window.location.origin || !event.data) {
      return;
    }

    if (event.data.type === "GUARDRAIL_CONFIG_INTERNAL") {
      state.jsKillswitchEnabled = Boolean(event.data.jsKillswitchEnabled);
    }
  });

  // mediaDevices is undefined on insecure contexts and getUserMedia may be
  // missing entirely; guard so the rest of the killswitch still installs.
  if (navigator.mediaDevices?.getUserMedia) {
    const originalGUM = navigator.mediaDevices.getUserMedia.bind(
      navigator.mediaDevices,
    );
    navigator.mediaDevices.getUserMedia = async function (c) {
      window.postMessage({ type: "GUARDRAIL_MEDIA_INTERNAL", constraints: c }, window.location.origin);
      return originalGUM(c);
    };
  }

  const originalAddEventListener = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (type, listener, options) {
    // Only intercept registrations on window/document: addEventListener on
    // arbitrary elements (buttons, inputs) with these names is harmless.
    if (
      typeof type === "string" &&
      ["beforeunload", "unload", "pagehide"].includes(type) &&
      (this === window || this === document)
    ) {
      report({
        severity: "medium",
        title: "Unload Hook Registered",
        desc: `The page registered a ${type} handler.`,
        kind: "unload-hook",
        note: type,
      });
      if (state.jsKillswitchEnabled && (type === "beforeunload" || type === "unload")) {
        return;
      }
    }

    return originalAddEventListener.call(this, type, listener, options);
  };

  const originalSetInterval = window.setInterval.bind(window);
  window.setInterval = function (handler, timeout, ...args) {
    if (typeof timeout === "number" && timeout >= 5000) {
      report({
        severity: "low",
        title: "Background Timer",
        desc: `A repeating timer was registered for ${timeout}ms.`,
        kind: "background-timer",
        note: String(timeout),
      });
      if (state.jsKillswitchEnabled && document.hidden) {
        return 0;
      }
    }

    return originalSetInterval(handler, timeout, ...args);
  };

  if (typeof window.requestIdleCallback === "function") {
    const originalIdleCallback = window.requestIdleCallback.bind(window);
    window.requestIdleCallback = function (callback, options) {
      // Idle callbacks are legitimate (deferred work). Report only when
      // the tab is hidden, where they are more likely to be background
      // activity; suppression still applies whenever enabled.
      if (document.hidden) {
        report({
          severity: "low",
          title: "Idle Callback Registered",
          desc: "The page scheduled background work with requestIdleCallback while hidden.",
          kind: "idle-work",
          note: "hidden",
        });
      }
      if (state.jsKillswitchEnabled) {
        return 0;
      }
      return originalIdleCallback(callback, options);
    };
  }

  const originalWindowOpen = window.open.bind(window);
  window.open = function (...args) {
    report({
      severity: "high",
      title: "Pop-up Attempt",
      desc: "The page attempted to open a new window or pop-under.",
      kind: "popup-attempt",
      target: String(args[0] || ""),
      domain: args[0] || "",
    });
    if (state.jsKillswitchEnabled) {
      return null;
    }
    return originalWindowOpen(...args);
  };

  const originalTitleDescriptor = Object.getOwnPropertyDescriptor(Document.prototype, "title");
  if (originalTitleDescriptor?.set) {
    Object.defineProperty(document, "title", {
      configurable: true,
      enumerable: originalTitleDescriptor.enumerable,
      get() {
        return originalTitleDescriptor.get.call(document);
      },
      set(value) {
        if (document.hidden) {
          report({
            severity: "medium",
            title: "Background Tab Rename",
            desc: `The page changed the tab title while hidden to "${String(value).slice(0, 80)}".`,
            kind: "tab-rename",
          });
          if (state.jsKillswitchEnabled) {
            return value;
          }
        }

        return originalTitleDescriptor.set.call(document, value);
      },
    });
  }

  // Track already-reported elements so re-scans (every mutation) do not
  // re-report the same element; the pause below still runs every time.
  const reportedMedia = new WeakSet();
  const observeMedia = () => {
    const mediaElements = document.querySelectorAll("video, audio");
    mediaElements.forEach((media) => {
      // Hidden means actually not rendered (display:none, hidden attr, or
      // detached), not merely muted or at zero volume — muted autoplay
      // videos are normal on the web.
      const isHidden =
        media.hidden ||
        media.getAttribute("aria-hidden") === "true" ||
        (media.offsetParent === null && !media.getClientRects().length);
      const hasAutoplay = media.autoplay || media.hasAttribute("autoplay");
      if (!(hasAutoplay && isHidden)) {
        return;
      }
      if (!reportedMedia.has(media)) {
        reportedMedia.add(media);
        report({
          severity: "medium",
          title: "Hidden Background Media",
          desc: "Detected autoplaying hidden media that can waste bandwidth in the background.",
          kind: "background-media",
          note: media.currentSrc || media.src || null,
        });
      }
      if (state.jsKillswitchEnabled) {
        media.pause?.();
        media.removeAttribute("autoplay");
      }
    });
  };

  // Mutations fire constantly on live pages; coalesce bursts into one scan.
  let mediaScanPending = false;
  const scheduleMediaScan = () => {
    if (mediaScanPending) {
      return;
    }
    mediaScanPending = true;
    setTimeout(() => {
      mediaScanPending = false;
      observeMedia();
    }, 500);
  };

  const observer = new MutationObserver(scheduleMediaScan);
  observer.observe(document.documentElement, { childList: true, subtree: true, attributes: true });
  document.addEventListener("visibilitychange", scheduleMediaScan, true);
  setTimeout(observeMedia, 1500);
})();
