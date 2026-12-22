/* Omega Server — Shared Client Helpers (base path, toast, ES/EN preference) */
(function (global) {
  "use strict";

  function basePath() {
    var p = global.location.pathname || "/";
    return p.endsWith("/") ? p : p.substring(0, p.lastIndexOf("/") + 1);
  }

  function getLang(fallback) {
    try {
      var saved = global.localStorage.getItem("omega_lang");
      if (saved === "es" || saved === "en") return saved;
    } catch (_) {}
    var nav = fallback || (global.navigator && global.navigator.language) || "en";
    return nav.toLowerCase().startsWith("es") ? "es" : "en";
  }

  function setLang(lang) {
    var code = lang === "es" ? "es" : "en";
    try { global.localStorage.setItem("omega_lang", code); } catch (_) {}
    global.location.reload();
  }

  function toast(msg, ms) {
    var el = global.document.getElementById("omega-toast");
    if (!el) {
      el = global.document.createElement("div");
      el.id = "omega-toast";
      el.className = "omega-toast";
      global.document.body.appendChild(el);
    }
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(el._timer);
    el._timer = setTimeout(function () { el.classList.remove("show"); }, ms || 3200);
  }

  function apiFetch(relPath, options) {
    var opts = Object.assign({ credentials: "same-origin", cache: "no-store" }, options || {});
    return global.fetch(basePath() + relPath, opts).then(function (r) {
      if (r.status === 401) {
        global.location.href = "/";
        throw new Error("Unauthorized");
      }
      return r.json().catch(function () { return {}; }).then(function (data) {
        return { ok: r.ok, status: r.status, data: data };
      });
    });
  }

  global.OmegaUI = {
    basePath: basePath,
    getLang: getLang,
    setLang: setLang,
    toast: toast,
    apiFetch: apiFetch
  };
})(window);
