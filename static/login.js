// Browser login: posts the scoped token to the same-origin session endpoint.
(function () {
  "use strict";

  function wire() {
    var form = document.getElementById("login-form");
    var input = document.getElementById("login-token");
    var status = document.getElementById("login-status");
    if (!form || !input || !status) return;
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var token = String(input.value || "").trim();
      if (!token) {
        status.textContent = "Enter a scoped sr_live_ token.";
        return;
      }
      status.textContent = "Signing in…";
      fetch("/api/v1/auth/session", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: token }),
      })
        .then(function (res) {
          return res.json().then(function (body) {
            return { ok: res.ok, status: res.status, body: body };
          });
        })
        .then(function (result) {
          if (!result.ok) {
            status.textContent =
              "Sign-in failed (" +
              String(result.status) +
              "): " +
              String((result.body && result.body.code) || "error");
            return;
          }
          try {
            window.sessionStorage.setItem("sunrise_csrf", String(result.body.csrf_token || ""));
          } catch (_) {}
          input.value = "";
          window.location.href = "/";
        })
        .catch(function () {
          status.textContent = "Sign-in request failed.";
        });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", wire);
  } else {
    wire();
  }
})();
