(function (root, factory) {
  var api = factory();
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.Oculus = api;
    
  }
})(typeof window !== "undefined" ? window : this, function () {
  var MAX_MOUSE_POINTS = 80;
  var MAX_KEY_INTERVALS = 80;
  var MAX_CLICKS = 40;
  var MAX_SCROLL_EVENTS = 50;
  var DEFAULT_NONCE_ENDPOINT = "http://localhost:8000/v1/telemetry/nonce";

  var state = {
    initialized: false,
    startedAt: Date.now(),
    sessionId: "",
    pageId: "",
    mousePoints: [],
    keyIntervals: [],
    clicks: [],
    scrollEvents: [],
    pasteCount: 0,
    focusSwitches: 0,
    visibilitySwitches: 0,
    lastKeydownAt: null,
    observer: null,
    telemetryNonceId: "",
    telemetryNonceToken: "",
    telemetryNonceExpiresAt: 0,
    telemetryNoncePromise: null,
  };

  function randomId(prefix) {
    var entropy = Math.random().toString(36).slice(2);
    return prefix + "_" + Date.now().toString(36) + "_" + entropy;
  }

  function fnv1aHash(input) {
    var hash = 0x811c9dc5;
    for (var i = 0; i < input.length; i += 1) {
      hash ^= input.charCodeAt(i);
      hash += (hash << 1) + (hash << 4) + (hash << 7) + (hash << 8) + (hash << 24);
    }
    return (hash >>> 0).toString(16).padStart(8, "0");
  }

  function toBase64(input) {
    if (typeof window !== "undefined" && window.TextEncoder) {
      var bytes = new TextEncoder().encode(input);
      var binary = "";
      for (var i = 0; i < bytes.length; i += 1) {
        binary += String.fromCharCode(bytes[i]);
      }
      return btoa(binary);
    }
    return btoa(unescape(encodeURIComponent(input)));
  }

  function nonceEndpoint() {
    if (typeof window !== "undefined" && typeof window.OCULUS_NONCE_ENDPOINT === "string") {
      var candidate = window.OCULUS_NONCE_ENDPOINT.trim();
      if (candidate) {
        return candidate;
      }
    }
    return DEFAULT_NONCE_ENDPOINT;
  }

  function parseExpiresAtToMs(raw) {
    if (!raw) {
      return 0;
    }
    var parsed = Date.parse(String(raw));
    if (isNaN(parsed)) {
      return 0;
    }
    return parsed;
  }

  function hasValidTelemetryNonce() {
    return (
      typeof state.telemetryNonceId === "string" &&
      state.telemetryNonceId.length > 0 &&
      typeof state.telemetryNonceToken === "string" &&
      state.telemetryNonceToken.length > 0 &&
      Date.now() + 1000 < Number(state.telemetryNonceExpiresAt || 0)
    );
  }

  function fetchTelemetryNonce(force) {
    var shouldForce = Boolean(force);
    if (!shouldForce && hasValidTelemetryNonce()) {
      return Promise.resolve(true);
    }

    if (state.telemetryNoncePromise) {
      return state.telemetryNoncePromise;
    }

    if (typeof fetch !== "function") {
      return Promise.resolve(false);
    }

    state.telemetryNoncePromise = fetch(nonceEndpoint(), {
      method: "GET",
      headers: { Accept: "application/json" },
    })
      .then(function (response) {
        if (!response.ok) {
          throw new Error("telemetry_nonce_fetch_failed");
        }
        return response.json();
      })
      .then(function (body) {
        var nonceId = typeof body.nonce_id === "string" ? body.nonce_id.trim() : "";
        var nonceToken = typeof body.nonce_token === "string" ? body.nonce_token.trim() : "";
        var expiresAtMs = parseExpiresAtToMs(body.expires_at);

        if (!nonceId || !nonceToken || expiresAtMs <= Date.now()) {
          throw new Error("invalid_telemetry_nonce_response");
        }

        state.telemetryNonceId = nonceId;
        state.telemetryNonceToken = nonceToken;
        state.telemetryNonceExpiresAt = expiresAtMs;
        return true;
      })
      .catch(function () {
        state.telemetryNonceId = "";
        state.telemetryNonceToken = "";
        state.telemetryNonceExpiresAt = 0;
        return false;
      })
      .finally(function () {
        state.telemetryNoncePromise = null;
      });

    return state.telemetryNoncePromise;
  }

  function pushBounded(arr, value, limit) {
    arr.push(value);
    if (arr.length > limit) {
      arr.splice(0, arr.length - limit);
    }
  }

  function ensureHoneypot(form) {
    if (!form || !form.querySelector) {
      return;
    }
    if (form.querySelector('input[name="oculus_trap"]')) {
      return;
    }

    var trap = document.createElement("input");
    trap.type = "text";
    trap.name = "oculus_trap";
    trap.style.display = "none";
    trap.tabIndex = -1;
    trap.autocomplete = "off";
    form.appendChild(trap);
  }

  function injectHoneypots() {
    var forms = document.querySelectorAll("form");
    for (var i = 0; i < forms.length; i += 1) {
      ensureHoneypot(forms[i]);
    }
  }

  function observeForms() {
    if (!window.MutationObserver || state.observer) {
      return;
    }

    state.observer = new MutationObserver(function (mutations) {
      for (var i = 0; i < mutations.length; i += 1) {
        var mutation = mutations[i];
        for (var j = 0; j < mutation.addedNodes.length; j += 1) {
          var node = mutation.addedNodes[j];
          if (!node || node.nodeType !== 1) {
            continue;
          }
          if (node.tagName === "FORM") {
            ensureHoneypot(node);
          } else if (node.querySelectorAll) {
            var nestedForms = node.querySelectorAll("form");
            for (var k = 0; k < nestedForms.length; k += 1) {
              ensureHoneypot(nestedForms[k]);
            }
          }
        }
      }
    });

    state.observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
    });
  }

  function onMouseMove(event) {
    pushBounded(
      state.mousePoints,
      [event.clientX, event.clientY, Date.now()],
      MAX_MOUSE_POINTS
    );
  }

  function onClick(event) {
    pushBounded(state.clicks, [event.clientX, event.clientY, Date.now()], MAX_CLICKS);
  }

  function onScroll(event) {
    var delta = typeof event.deltaY === "number" ? event.deltaY : 0;
    pushBounded(state.scrollEvents, [delta, Date.now()], MAX_SCROLL_EVENTS);
  }

  function onKeyDown() {
    var now = Date.now();
    if (state.lastKeydownAt !== null) {
      var delta = now - state.lastKeydownAt;
      if (delta >= 0) {
        pushBounded(state.keyIntervals, delta, MAX_KEY_INTERVALS);
      }
    }
    state.lastKeydownAt = now;
  }

  function onPaste() {
    state.pasteCount += 1;
  }

  function onFocusSwitch() {
    state.focusSwitches += 1;
  }

  function onVisibilityChange() {
    state.visibilitySwitches += 1;
  }

  function getHoneypotValue() {
    var traps = document.querySelectorAll('input[name="oculus_trap"]');
    if (!traps || traps.length === 0) {
      return "";
    }

    var firstValue = "";
    for (var i = 0; i < traps.length; i += 1) {
      var value = (traps[i].value || "").trim();
      if (!firstValue) {
        firstValue = value;
      }
      if (value) {
        return value;
      }
    }
    return firstValue;
  }

  function getSessionId() {
    try {
      var key = "oculus_session_id";
      var existing = sessionStorage.getItem(key);
      if (existing) {
        return existing;
      }
      var generated = randomId("sess");
      sessionStorage.setItem(key, generated);
      return generated;
    } catch (err) {
      return randomId("sess");
    }
  }

  function collectEnvironment() {
    var nav = typeof navigator !== "undefined" ? navigator : {};
    var scr = typeof screen !== "undefined" ? screen : {};

    return {
      user_agent: nav.userAgent || "",
      platform: nav.platform || "",
      language: nav.language || "",
      languages: Array.isArray(nav.languages) ? nav.languages.slice(0, 8) : [],
      timezone_offset: new Date().getTimezoneOffset(),
      screen_width: scr.width || 0,
      screen_height: scr.height || 0,
      viewport_width: window.innerWidth || 0,
      viewport_height: window.innerHeight || 0,
      color_depth: scr.colorDepth || 0,
      hardware_concurrency: nav.hardwareConcurrency || 0,
      device_memory: nav.deviceMemory || 0,
      max_touch_points: nav.maxTouchPoints || 0,
      cookie_enabled: Boolean(nav.cookieEnabled),
      do_not_track: nav.doNotTrack || "",
    };
  }

  function buildFingerprintHash(environment) {
    var raw = [
      environment.user_agent,
      environment.platform,
      environment.language,
      (environment.languages || []).join(","),
      environment.timezone_offset,
      environment.screen_width,
      environment.screen_height,
      environment.viewport_width,
      environment.viewport_height,
      environment.color_depth,
      environment.hardware_concurrency,
      environment.device_memory,
      environment.max_touch_points,
      environment.do_not_track,
    ].join("|");

    return fnv1aHash(raw);
  }

  function init() {
    if (state.initialized) {
      return;
    }

    state.initialized = true;
    state.sessionId = getSessionId();
    state.pageId = randomId("page");
    state.startedAt = Date.now();

    injectHoneypots();
    observeForms();

    window.addEventListener("mousemove", onMouseMove, { passive: true });
    window.addEventListener("keydown", onKeyDown, { passive: true });
    window.addEventListener("click", onClick, { passive: true });
    window.addEventListener("wheel", onScroll, { passive: true });
    window.addEventListener("focus", onFocusSwitch, { passive: true });
    window.addEventListener("blur", onFocusSwitch, { passive: true });
    document.addEventListener("paste", onPaste, true);
    document.addEventListener("visibilitychange", onVisibilityChange, true);

    fetchTelemetryNonce(false);
  }

  function getPayload(extra) {
    if (!state.initialized) {
      init();
    }

    var capturedAt = Date.now();
    var environment = collectEnvironment();
    if (!hasValidTelemetryNonce()) {
      fetchTelemetryNonce(false);
    }
    var payload = {
      version: "2.0",
      started_at_ms: state.startedAt,
      captured_at_ms: capturedAt,
      time_on_page_ms: capturedAt - state.startedAt,
      session_id: state.sessionId,
      page_id: state.pageId,
      webdriver: Boolean(navigator.webdriver),
      oculus_trap: getHoneypotValue(),
      mouse: state.mousePoints.slice(),
      key_intervals_ms: state.keyIntervals.slice(),
      clicks: state.clicks.slice(),
      scroll: state.scrollEvents.slice(),
      paste_count: state.pasteCount,
      focus_switches: state.focusSwitches,
      visibility_switches: state.visibilitySwitches,
      environment: environment,
      fingerprint_hash: buildFingerprintHash(environment),
      telemetry_nonce_id: hasValidTelemetryNonce() ? state.telemetryNonceId : "",
      telemetry_nonce_token: hasValidTelemetryNonce() ? state.telemetryNonceToken : "",
    };

    if (extra && typeof extra === "object") {
      for (var key in extra) {
        if (Object.prototype.hasOwnProperty.call(extra, key)) {
          payload[key] = extra[key];
        }
      }
    }

    return toBase64(JSON.stringify(payload));
  }

  function getPayloadAsync(extra) {
    return fetchTelemetryNonce(false).then(function () {
      return getPayload(extra);
    });
  }

  function refreshTelemetryNonce() {
    return fetchTelemetryNonce(true);
  }

  function reset() {
    state.mousePoints = [];
    state.keyIntervals = [];
    state.clicks = [];
    state.scrollEvents = [];
    state.lastKeydownAt = null;
    state.pasteCount = 0;
    state.focusSwitches = 0;
    state.visibilitySwitches = 0;
    state.pageId = randomId("page");
    state.startedAt = Date.now();
    state.telemetryNonceId = "";
    state.telemetryNonceToken = "";
    state.telemetryNonceExpiresAt = 0;
    injectHoneypots();
    fetchTelemetryNonce(true);
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", init, { once: true });
    } else {
      init();
    }
    window.addEventListener("load", init, { once: true });
  }

  return {
    init: init,
    reset: reset,
    getPayload: getPayload,
    getPayloadAsync: getPayloadAsync,
    refreshTelemetryNonce: refreshTelemetryNonce,
    getVersion: function () { return "2.0"; },
  };
});










