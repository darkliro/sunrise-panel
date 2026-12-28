// Read-only progressive enhancement: SSE live values, console tail, server switcher.
// DOM is built exclusively with createElement/textContent; no third-party code.
(function () {
  "use strict";

  function setText(el, text) {
    if (el) el.textContent = text;
  }

  function connectRss() {
    var rssEl = document.querySelector('[data-live="rss"]');
    if (!rssEl || typeof EventSource === "undefined") return;
    var source = new EventSource("/api/v1/stream");
    source.addEventListener("metrics", function (ev) {
      try {
        var data = JSON.parse(ev.data);
        if (typeof data.rss_kib === "number") {
          setText(rssEl, Math.round(data.rss_kib / 1024) + " MiB RSS");
        }
      } catch (_) {}
    });
    source.onerror = function () {
      setText(rssEl, "RSS stream reconnecting…");
    };
  }

  function connectConsole() {
    var log = document.getElementById("console-log");
    if (!log || typeof EventSource === "undefined") return;
    var url = log.getAttribute("data-stream");
    if (!url) return;
    var stateEl = document.querySelector('[data-live="stream-state"]');
    var source = new EventSource(url);
    source.onopen = function () {
      setText(stateEl, "SSE live (read-only)");
    };
    source.addEventListener("log", function (ev) {
      try {
        var rec = JSON.parse(ev.data);
        var line = document.createElement("span");
        line.className = "log-line log-" + String(rec.level || "info").replace(/[^a-z]/g, "");
        var seq = document.createElement("span");
        seq.className = "log-seq";
        seq.textContent = String(rec.seq);
        var src = document.createElement("span");
        src.className = "log-src";
        src.textContent = "[" + String(rec.source || "console").replace(/[^a-zA-Z0-9_.-]/g, "") + "]";
        var msg = document.createElement("span");
        msg.textContent = " " + String(rec.message || "");
        line.appendChild(seq);
        line.appendChild(src);
        line.appendChild(msg);
        log.appendChild(line);
        while (log.childNodes.length > 500) {
          log.removeChild(log.firstChild);
        }
        log.scrollTop = log.scrollHeight;
      } catch (_) {}
    });
    source.onerror = function () {
      setText(stateEl, "SSE reconnecting…");
    };
  }

  function connectServerSwitcher() {
    var selects = document.querySelectorAll("[data-server-switcher]");
    for (var i = 0; i < selects.length; i++) {
      (function (sel) {
        sel.addEventListener("change", function () {
          if (!sel.value) return;
          window.location.href = "/servers/" + encodeURIComponent(sel.value);
        });
      })(selects[i]);
    }
  }

  function init() {
    connectRss();
    connectConsole();
    connectServerSwitcher();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
