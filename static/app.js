// Sunrise panel progressive enhancement: SSE live values, server switcher, and DOM-safe actions.
// DOM is built exclusively with createElement/textContent; no raw HTML sinks, no inline handlers.
(function () {
  "use strict";

  function setText(el, text) {
    if (el) el.textContent = text;
  }

  function csrfToken() {
    try {
      return window.sessionStorage.getItem("sunrise_csrf") || "";
    } catch (_) {
      return "";
    }
  }

  function randomId() {
    if (window.crypto && typeof window.crypto.randomUUID === "function") {
      return window.crypto.randomUUID();
    }
    var bytes = new Uint8Array(16);
    if (window.crypto && typeof window.crypto.getRandomValues === "function") {
      window.crypto.getRandomValues(bytes);
    } else {
      for (var i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    var hex = [];
    for (var j = 0; j < bytes.length; j++) {
      hex.push(("0" + bytes[j].toString(16)).slice(-2));
    }
    return hex.join("");
  }

  function withCsrfQuery(url) {
    var token = csrfToken();
    if (!token || !url || url.indexOf("csrf=") !== -1) return url;
    return url + (url.indexOf("?") === -1 ? "?" : "&") + "csrf=" + encodeURIComponent(token);
  }

  function toast(message, kind) {
    var stack = document.querySelector(".toast-stack");
    if (!stack) {
      stack = document.createElement("div");
      stack.className = "toast-stack";
      stack.setAttribute("aria-live", "polite");
      document.body.appendChild(stack);
    }
    var item = document.createElement("div");
    item.className = "toast toast-" + (kind || "ok");
    item.setAttribute("role", "status");
    item.textContent = String(message || "");
    stack.appendChild(item);
    window.setTimeout(function () {
      if (item.parentNode) item.parentNode.removeChild(item);
    }, 6000);
  }

  function modalForm(opts) {
    return new Promise(function (resolve) {
      var backdrop = document.createElement("div");
      backdrop.className = "modal-backdrop";
      var dialog = document.createElement("div");
      dialog.className = "modal";
      dialog.setAttribute("role", "dialog");
      dialog.setAttribute("aria-modal", "true");
      var title = document.createElement("h2");
      title.textContent = opts.title || "Confirm action";
      dialog.appendChild(title);
      if (opts.message) {
        var msg = document.createElement("p");
        msg.className = "muted";
        msg.textContent = opts.message;
        dialog.appendChild(msg);
      }
      var form = document.createElement("form");
      form.className = "stack-form";
      var fields = opts.fields || [];
      var inputs = {};
      fields.forEach(function (f) {
        var label = document.createElement("label");
        label.className = "field";
        var caption = document.createElement("span");
        caption.textContent = f.label;
        label.appendChild(caption);
        var el;
        if (f.type === "textarea") {
          el = document.createElement("textarea");
          el.rows = 3;
          el.maxLength = f.maxlength || 512;
        } else {
          el = document.createElement("input");
          el.type = f.type || "text";
          if (f.maxlength) el.maxLength = f.maxlength;
        }
        el.name = f.name;
        el.required = !!f.required;
        if (f.value) el.value = f.value;
        if (f.placeholder) el.placeholder = f.placeholder;
        label.appendChild(el);
        form.appendChild(label);
        inputs[f.name] = el;
      });
      var actions = document.createElement("div");
      actions.className = "modal-actions";
      var cancel = document.createElement("button");
      cancel.type = "button";
      cancel.className = "btn-secondary";
      cancel.textContent = "Cancel";
      var ok = document.createElement("button");
      ok.type = "submit";
      ok.className = opts.danger ? "btn-danger" : "btn-primary";
      ok.textContent = opts.confirmLabel || "Confirm";
      actions.appendChild(cancel);
      actions.appendChild(ok);
      form.appendChild(actions);
      dialog.appendChild(form);
      backdrop.appendChild(dialog);
      document.body.appendChild(backdrop);

      function finish(result) {
        document.removeEventListener("keydown", onKey);
        if (backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
        resolve(result);
      }
      function onKey(ev) {
        if (ev.key === "Escape") finish(null);
      }
      document.addEventListener("keydown", onKey);
      cancel.addEventListener("click", function () {
        finish(null);
      });
      backdrop.addEventListener("click", function (ev) {
        if (ev.target === backdrop) finish(null);
      });
      form.addEventListener("submit", function (ev) {
        ev.preventDefault();
        var out = {};
        for (var name in inputs) {
          if (!Object.prototype.hasOwnProperty.call(inputs, name)) continue;
          if (inputs[name].required && !String(inputs[name].value || "").trim()) {
            inputs[name].focus();
            return;
          }
          out[name] = String(inputs[name].value || "");
        }
        finish(out);
      });
      var first = fields.length ? inputs[fields[0].name] : ok;
      if (first && typeof first.focus === "function") first.focus();
    });
  }

  function encodeBase64Text(text) {
    var bytes = new TextEncoder().encode(text);
    var binary = "";
    for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return window.btoa(binary);
  }

  function fileToBase64(file) {
    return new Promise(function (resolve, reject) {
      var reader = new FileReader();
      reader.onload = function () {
        var result = String(reader.result || "");
        var comma = result.indexOf(",");
        resolve(comma >= 0 ? result.slice(comma + 1) : result);
      };
      reader.onerror = function () {
        reject(new Error("file read failed"));
      };
      reader.readAsDataURL(file);
    });
  }

  function parseKvLines(text) {
    var out = {};
    String(text || "")
      .split(/\r?\n/)
      .forEach(function (line) {
        var trimmed = line.trim();
        if (!trimmed || trimmed.charAt(0) === "#") return;
        var idx = trimmed.indexOf("=");
        if (idx <= 0) return;
        var key = trimmed.slice(0, idx).trim();
        var value = trimmed.slice(idx + 1);
        if (key.charAt(0) === "!") {
          out[key.slice(1).trim()] = null;
        } else {
          out[key] = value;
        }
      });
    return out;
  }

  async function postJson(url, body) {
    var token = csrfToken();
    var headers = {
      "content-type": "application/json",
      "X-CSRF-Token": token,
      "X-Sunrise-CSRF": token,
    };
    if (body && body.idempotency_key) {
      headers["Idempotency-Key"] = body.idempotency_key;
    }
    var res = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: headers,
      body: JSON.stringify(body || {}),
    });
    var json = {};
    try {
      json = await res.json();
    } catch (_) {
      json = {};
    }
    return { ok: res.ok, status: res.status, body: json };
  }

  async function serializeForm(form) {
    var input = {};
    var reason = null;
    var elements = form.querySelectorAll("input[name], select[name], textarea[name]");
    for (var i = 0; i < elements.length; i++) {
      var el = elements[i];
      var name = el.name;
      if (!name || el.disabled) continue;
      if (el.type === "submit" || el.type === "button" || el.type === "reset") continue;
      var value;
      if (el.type === "checkbox") {
        value = !!el.checked;
      } else if (el.type === "radio") {
        if (!el.checked) continue;
        value = el.value;
      } else if (el.type === "file") {
        if (!el.files || !el.files.length) {
          if (el.required) throw new Error("Please choose a file for " + name);
          continue;
        }
        if (el.hasAttribute("data-b64-file") || el.hasAttribute("data-b64-text")) {
          value = await fileToBase64(el.files[0]);
        } else {
          value = el.files[0].name;
        }
      } else if (el.hasAttribute("data-b64-text")) {
        value = encodeBase64Text(String(el.value || ""));
      } else {
        var type = el.getAttribute("data-type");
        if (type === "number") {
          value = el.value === "" ? null : Number(el.value);
        } else if (type === "bool") {
          value = String(el.value) === "true";
        } else if (type === "kv-lines") {
          value = parseKvLines(el.value);
        } else if (type === "json") {
          value = el.value ? JSON.parse(el.value) : null;
        } else {
          value = el.value;
        }
      }
      if (name === "reason") reason = String(value || "");
      else input[name] = value;
    }
    return { input: input, reason: reason };
  }

  function readBinding(el) {
    var url = el.getAttribute("data-action") || el.getAttribute("data-action-url") || "";
    var panel = el.getAttribute("data-panel") || "";
    var actionId = el.getAttribute("data-action-id") || "";
    if (url && url.indexOf("/") !== 0) {
      actionId = actionId || url;
      url = "/api/v1/panels/" + encodeURIComponent(panel) + "/actions/" + encodeURIComponent(actionId);
    }
    if (!url && panel && actionId) {
      url = "/api/v1/panels/" + encodeURIComponent(panel) + "/actions/" + encodeURIComponent(actionId);
    }
    var target = null;
    var targetRaw = el.getAttribute("data-target");
    if (targetRaw) {
      try {
        target = JSON.parse(targetRaw);
      } catch (_) {}
    }
    var input = {};
    var inputRaw = el.getAttribute("data-input");
    if (inputRaw) {
      try {
        input = JSON.parse(inputRaw);
      } catch (_) {}
    }
    return {
      url: url,
      panel: panel,
      actionId: actionId,
      kind: el.getAttribute("data-kind") || "",
      serverId: el.getAttribute("data-server") || "",
      revision: Number(el.getAttribute("data-revision") || "1"),
      resource: el.getAttribute("data-resource") || null,
      reasonMode: el.getAttribute("data-reason") || "optional",
      confirm: el.getAttribute("data-confirm") || "",
      preview: el.getAttribute("data-preview") || "",
      targetPathField: el.getAttribute("data-target-path-field") || "",
      target: target,
      input: input,
      refresh: el.getAttribute("data-refresh") !== "false",
    };
  }

  function stepUpResource(input, kind) {
    input = input || {};
    var k = input.kind || kind || "";
    switch (k) {
      case "inventory_slot_edit": {
        var c = input.container || {};
        if (c.kind === "player_inventory") return "player_inventory:" + (c.player_id || "");
        if (c.kind === "player_ender_chest") return "player_ender_chest:" + (c.player_id || "");
        if (c.kind === "player_armor") return "player_armor:" + (c.player_id || "");
        if (c.kind === "block_container") return "block:" + (c.dimension || "") + ":" + c.x + ":" + c.y + ":" + c.z;
        if (c.kind === "modded_custom") return "modded:" + (c.container_id || "");
        return "";
      }
      case "server_lifecycle": return (input.server_id || "") + ":" + (input.op || "");
      case "console_command": return String(input.command || "");
      case "moderation": return (input.player_id || "") + ":" + (input.op || "");
      case "announcement_send": {
        var sc = input.scope || {};
        return sc.kind === "server" ? (sc.server_id || "") : "network";
      }
      case "file_write":
      case "file_delete": return String(input.path || "");
      case "file_rename": return String(input.path || "") + "->" + String(input.new_path || "");
      case "backup_create": return String(input.server_id || "");
      case "backup_restore":
      case "backup_delete":
      case "backup_pin":
      case "backup_unpin": return String(input.backup_id || "");
      case "cron_upsert": return String(input.job_id || input.name || "");
      case "cron_delete":
      case "cron_run_now": return String(input.job_id || "");
      case "rollback_execute": return String(input.preview_id || input.plan_id || "");
      case "config_apply":
      case "config_undo": return String(input.file || "");
      case "permission_tree_apply": return String(input.server_id || "");
      case "permission_tree_undo": return String(input.snapshot_id || "");
      case "proxy_backend_add":
      case "proxy_backend_drain":
      case "proxy_backend_undrain":
      case "proxy_backend_remove":
        return String(input.proxy_id || "") + ":" + String(input.backend_id || "");
      case "proxy_transfer_player":
        return String(input.proxy_id || "") + ":" + String(input.player_id || "") + ":" + String(input.to_backend || "");
      case "proxy_maintenance_set":
      case "proxy_motd_set":
      case "proxy_forced_hosts_set":
      case "proxy_cap_set": return String(input.proxy_id || "");
      case "rolling_restart_start": return String(input.group_id || "");
      case "rolling_restart_pause":
      case "rolling_restart_abort":
      case "rolling_restart_resume": return String(input.run_id || "");
      case "report_claim":
      case "report_close":
      case "report_escalate":
      case "report_comment": return String(input.report_id || "");
      case "anticheat_decision": return String(input.item_id || "");
      case "economy_case_create": return String(input.subject_player_id || "");
      case "economy_case_update": return String(input.case_id || "");
      case "player_ip_unmask": return String(input.player_id || "");
      case "appeal_decide": return String(input.appeal_id || "");
      case "liveops_schedule": return String(input.schedule_id || ((input.server_id || "") + ":" + String(input.at_ms || "")));
      case "liveops_cancel": return String(input.schedule_id || "");
      case "staff_handover_write": return "staff_handover";
      case "mod_install_catalog":
      case "mod_enable":
      case "mod_disable":
      case "mod_update":
      case "mod_remove":
      case "mod_fleet_rollout": return String(input.mod_id || "");
      case "mod_upload_install": return String(input.filename || "");
      case "mod_rollback": return String(input.snapshot_id || "");
      case "datapack_install": return String(input.world_id || "") + ":" + String(input.filename || "");
      case "datapack_enable":
      case "datapack_disable":
      case "datapack_remove":
        return String(input.world_id || "") + ":" + String(input.pack_id || "");
      case "datapack_reorder":
      case "datapack_reload": return String(input.world_id || "");
      case "datapack_rollback":
        return String(input.world_id || "") + ":" + String(input.snapshot_id || "");
      case "resource_pack_upload": return String(input.filename || "");
      case "resource_pack_activate":
      case "resource_pack_remove":
        return String(input.version_id || input.pack_id || "");
      case "resource_pack_external_url_set": return String(input.url || "");
      case "resource_pack_rollback": return String(input.snapshot_id || "");
      case "server_properties_apply": return "server.properties";
      default: return String(input.path || input.backup_id || input.id || "");
    }
  }

  async function sunriseAction(opts) {
    opts = opts || {};
    var cfg = {
      url: opts.url || "",
      panel: opts.panelId || opts.panel || "",
      actionId: opts.actionId || "",
      kind: opts.kind || "",
      serverId: opts.serverId || opts.server || "",
      revision: opts.expectedRevision !== undefined ? Number(opts.expectedRevision) : Number(opts.revision || 1),
      resource: opts.resource || null,
      reasonMode: opts.requireReason === false || opts.reason === false ? "optional" : opts.reason === "optional" ? "optional" : opts.reason === "none" ? "none" : "required",
      confirm: opts.confirm || "",
      preview: opts.preview || "",
      targetPathField: opts.targetPathField || "",
      target: opts.target || null,
      input: opts.input || {},
      refresh: opts.refresh !== false,
      directBody: opts.body || null,
    };
    if (!cfg.url && cfg.panel && cfg.actionId) {
      cfg.url = "/api/v1/panels/" + encodeURIComponent(cfg.panel) + "/actions/" + encodeURIComponent(cfg.actionId);
    }
    if (!cfg.url) {
      toast("Action URL is missing", "crit");
      return { ok: false };
    }
    if (!cfg.directBody) {
      var modalFields = [];
      if (cfg.reasonMode === "required") {
        modalFields.push({ name: "reason", label: "Reason (required, audited)", type: "textarea", required: true, maxlength: 512 });
      }
      if (cfg.confirm || modalFields.length) {
        var result = await modalForm({
          title: cfg.confirm ? "Confirm action" : "Reason required",
          message: cfg.confirm || "",
          fields: modalFields,
          confirmLabel: "Proceed",
          danger: cfg.reasonMode === "required" || /kill|delete|remove|restore|ban|unmask/i.test(cfg.kind),
        });
        if (!result) return { ok: false, cancelled: true };
        if (result.reason) {
          cfg.reasonText = result.reason;
        }
      }
    }
    var input = cfg.input || {};
    var body;
    if (cfg.directBody) {
      body = Object.assign({}, cfg.directBody);
      body.idempotency_key = body.idempotency_key || randomId();
      if (cfg.reasonText) body.reason = cfg.reasonText;
      if (body.expected_revision === undefined && cfg.revision) body.expected_revision = cfg.revision;
    } else {
      var target = cfg.target ? Object.assign({}, cfg.target) : {
        kind: "server",
        server_id: cfg.serverId,
      };
      if (cfg.targetPathField) {
        target.kind = "file";
        target.server_id = cfg.serverId;
        target.path = String(input[cfg.targetPathField] || target.path || "");
      }
      body = {
        schema_version: 1,
        panel_id: cfg.panel,
        action_id: cfg.actionId,
        kind: cfg.kind,
        target: target,
        expected_revision: cfg.revision,
        idempotency_key: randomId(),
        input: input,
      };
      if (cfg.reasonText) body.reason = cfg.reasonText;
    }

    if (cfg.preview === "backup_restore") {
      var previewBody = {
        kind: "backup_restore",
        server_id: cfg.serverId || (target && target.server_id) || "",
        backup_id: (input && input.backup_id) || "",
      };
      var previewRes = await postJson("/api/v1/previews", previewBody);
      if (!previewRes.ok) {
        toast("Preview failed: " + String(previewRes.body.message || previewRes.body.code || previewRes.status), "crit");
        return { ok: false, status: previewRes.status, body: previewRes.body };
      }
      var preview = previewRes.body.preview || {};
      body.input = Object.assign({}, body.input, {
        preview_id: preview.preview_id,
        preview_sha256: preview.preview_sha256,
      });
    }

    var res = await postJson(cfg.url, body);
    if (res.status === 403 && res.body && res.body.code === "step_up_required") {
      var tokenResult = await modalForm({
        title: "Step-up re-authentication",
        message: "Re-enter your scoped token to authorize this destructive action.",
        fields: [{ name: "token", label: "Scoped token (sr_live_…)", type: "password", required: true, maxlength: 512 }],
        confirmLabel: "Authorize",
        danger: true,
      });
      if (!tokenResult) return { ok: false, cancelled: true };
      var stepServer = cfg.serverId || (body.target && body.target.server_id) || (body.input && body.input.server_id) || "";
      var stepResource = cfg.resource || stepUpResource(body.input, body.kind || cfg.kind);
      var stepRes = await postJson("/api/v1/step-up", {
        token: tokenResult.token,
        reason: body.reason || cfg.reasonText || "step-up authorization",
        action: body.kind,
        server_id: stepServer,
        resource: stepResource,
        revision: body.expected_revision,
      });
      if (!stepRes.ok) {
        toast("Step-up failed: " + String(stepRes.body.message || stepRes.body.code || stepRes.status), "crit");
        return { ok: false, status: stepRes.status, body: stepRes.body };
      }
      body.step_up_token = stepRes.body.step_up_token;
      res = await postJson(cfg.url, body);
    }
    if (!res.ok) {
      toast("Action failed: " + String(res.body.message || res.body.code || res.status), "crit");
      return { ok: false, status: res.status, body: res.body };
    }
    toast("Action applied", "ok");
    if (opts.onSuccess && typeof opts.onSuccess === "function") {
      opts.onSuccess(res.body);
    }
    if (cfg.refresh) {
      window.setTimeout(function () {
        window.location.reload();
      }, 250);
    }
    return { ok: true, status: res.status, body: res.body };
  }

  window.sunriseAction = sunriseAction;

  async function handleElement(el) {
    if (el.tagName === "FORM") return;
    var form = el.closest("form[data-action-form]");
    if (form && (el.type === "submit" || el.type === "button" && !el.hasAttribute("data-action"))) return;
    var cfg = readBinding(el);
    if (!cfg.url) return;
    var input = Object.assign({}, cfg.input);
    var reasonText = "";
    if (form) {
      var serialized = await serializeForm(form);
      input = Object.assign(input, serialized.input);
      if (serialized.reason) reasonText = serialized.reason;
    }
    if (reasonText) cfg.reasonText = reasonText;
    if (input.reason && !cfg.reasonText) {
      cfg.reasonText = input.reason;
      delete input.reason;
    }
    await sunriseAction({
      url: cfg.url,
      panelId: cfg.panel,
      actionId: cfg.actionId,
      kind: cfg.kind,
      serverId: cfg.serverId,
      revision: cfg.revision,
      resource: cfg.resource,
      requireReason: cfg.reasonMode === "required",
      reason: cfg.reasonMode === "optional" ? "optional" : cfg.reasonMode,
      confirm: cfg.confirm,
      preview: cfg.preview,
      targetPathField: cfg.targetPathField,
      target: cfg.target,
      input: input,
      refresh: cfg.refresh,
    });
  }

  function copyToClipboard(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      return navigator.clipboard.writeText(text).catch(function () {
        return fallbackCopy(text);
      });
    }
    return Promise.resolve(fallbackCopy(text));
  }

  function fallbackCopy(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand("copy");
    } catch (_) {}
    document.body.removeChild(area);
  }

  function bindCopyButtons() {
    document.addEventListener("click", function (ev) {
      var el = ev.target && ev.target.closest ? ev.target.closest("[data-copy]") : null;
      if (!el) return;
      ev.preventDefault();
      var value = el.getAttribute("data-copy") || "";
      if (!value) return;
      copyToClipboard(value).then(
        function () {
          toast("Copied to clipboard", "ok");
        },
        function () {
          toast("Copy failed", "crit");
        }
      );
    });
  }

  function bindActions() {
    document.addEventListener("click", function (ev) {
      var el = ev.target && ev.target.closest ? ev.target.closest("[data-action]") : null;
      if (!el) return;
      if (el.tagName === "FORM" || el.hasAttribute("data-action-form")) return;
      ev.preventDefault();
      handleElement(el).catch(function (err) {
        toast("Action failed: " + String(err && err.message ? err.message : err), "crit");
      });
    });
    document.addEventListener("submit", function (ev) {
      var form = ev.target && ev.target.closest ? ev.target.closest("form[data-action-form]") : null;
      if (!form) return;
      ev.preventDefault();
      handleElement(form).catch(function (err) {
        toast("Action failed: " + String(err && err.message ? err.message : err), "crit");
      });
    });
  }

  function connectRss() {
    var rssEl = document.querySelector('[data-live="rss"]');
    if (!rssEl || typeof EventSource === "undefined") return;
    var source = new EventSource(withCsrfQuery("/api/v1/stream"));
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
    var source = new EventSource(withCsrfQuery(url));
    source.onopen = function () {
      setText(stateEl, "SSE live");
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
    bindCopyButtons();
    bindActions();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
