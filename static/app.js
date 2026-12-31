(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const state = { traps: [], events: [], stats: {}, config: {}, newestId: null };

  const TRAP_HELP = {
    ssh: "OpenSSH banner decoy — captures scanners & probes",
    telnet: "Stateful Linux shell — captures creds & commands",
    ftp: "vsFTPd banner decoy — captures creds & probes",
    web: "Custom login portal — captures creds, SQLi & scans",
  };

  function esc(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function notify(text, kind = "ok") {
    const stack = $("toastStack");
    if (!stack) return;
    const icon = kind === "err" ? "⚠️" : kind === "info" ? "✨" : "✅";
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.innerHTML = `<span>${icon}</span><span>${esc(text)}</span>`;
    stack.appendChild(el);
    setTimeout(() => {
      el.classList.add("out");
      setTimeout(() => el.remove(), 340);
    }, 2000);
  }

  function showMsg(id, text, ok = true) {
    notify(text, ok ? "ok" : "err");
    const el = $(id);
    if (el) {
      el.textContent = text;
      el.className = `msg ${ok ? "ok" : "err"}`;
    }
  }

  function timeShort(iso) {
    try { return new Date(iso).toLocaleTimeString(); } catch { return iso; }
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    return data;
  }

  async function loadAll() {
    const ov = await api("/api/overview");
    state.traps = ov.traps || [];
    state.events = ov.events || [];
    state.stats = ov.stats || {};
    state.config = ov.config || {};
    renderAll();
  }

  function renderAll() {
    renderStats();
    renderTraps();
    renderConfig();
    renderLog();
  }

  function renderStats() {
    const s = state.stats || {};
    $("statTotal").textContent = s.total_events || 0;
    $("statIps").textContent = s.unique_attackers || 0;
    $("statCreds").textContent = s.credentials_caught || 0;
  }

  function renderTraps() {
    $("trapList").innerHTML = state.traps
      .map((t) => {
        const webHref = t.port === 80 ? "http://127.0.0.1" : `http://127.0.0.1:${t.port}`;
        const open = t.id === "web" ? `<a class="trap-open" href="${webHref}" target="_blank" rel="noopener">Open ↗</a>` : "";
        return `
        <div class="trap-row">
          <div>
            <div class="trap-name">
              <i class="dot ${t.running ? "" : "off"}"></i>
              ${esc(t.name)} <span class="trap-port">:${t.port}</span> ${open}
            </div>
            <div class="trap-desc">${esc(TRAP_HELP[t.id] || "")}${t.error ? ` — ${esc(t.error)}` : ""}</div>
          </div>
          <label class="toggle" title="Toggle ${esc(t.name)}">
            <input type="checkbox" data-trap="${esc(t.id)}" ${t.running ? "checked" : ""} />
            <span class="slider"></span>
          </label>
        </div>`;
      })
      .join("");
  }

  function renderConfig() {
    const c = state.config || {};
    $("tgEnabled").checked = Boolean(c.telegram_enabled);
    $("tgChatId").value = c.telegram_chat_id || "";
    if (c.telegram_bot_token_set) {
      $("tgToken").placeholder = `Saved (${c.telegram_bot_token_masked})`;
      $("tgTokenHint").textContent = "Token saved locally — leave blank to keep.";
    }
    $("cfgHostname").value = c.server_hostname || "prod-app-02";
    $("cfgSshBanner").value = c.ssh_banner || "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6";
    $("cfgWebTitle").value = c.web_portal_title || "Gateway Management Console";
    $("cfgWebSubtitle").value = c.web_portal_subtitle || "Firmware v4.2.1 • Authorized Personnel Only";
  }

  function getFilteredEvents() {
    const svc = $("filterService")?.value || "";
    return state.events.filter((e) => !svc || e.service === svc);
  }

  function renderLog() {
    const body = $("logBody");
    const items = getFilteredEvents();
    if (!items.length) {
      const msg = state.events.length ? "No events match the selected port." : "Listening silently for real incoming traffic…";
      body.innerHTML = `<tr><td colspan="6" class="empty">${msg}</td></tr>`;
      return;
    }
    body.innerHTML = items
      .slice(0, 100)
      .map((e) => {
        const geo = (e.meta && e.meta.geo && e.meta.geo.label) ? ` <span style="color:var(--muted);font-size:11px">(${esc(e.meta.geo.label)})</span>` : "";
        const cls = state.newestId === e.id ? "row-new" : "";
        return `
      <tr class="${cls}">
        <td class="mono" style="color:var(--muted)">${timeShort(e.created_at)}</td>
        <td><span class="tag svc">${esc(e.service)}</span></td>
        <td><span class="tag ${esc(e.severity)}">${esc(e.severity)}</span></td>
        <td class="mono">${esc(e.source_ip)}${geo}</td>
        <td>${esc(e.category)}</td>
        <td class="payload" title="${esc(e.payload)}">${esc(e.payload)}</td>
      </tr>`;
      })
      .join("");
    state.newestId = null;
  }

  function connectWS() {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/ws`);
    ws.onopen = () => {
      $("wsDot").className = "dot";
      $("statusText").textContent = "LIVE";
    };
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.event === "attack_event") {
          state.newestId = msg.data.event.id;
          state.events.unshift(msg.data.event);
          state.stats = msg.data.stats;
          renderStats();
          renderLog();
          const evData = msg.data.event;
          notify(`${evData.service.toUpperCase()} hit from ${evData.source_ip}`, evData.severity === "critical" || evData.severity === "high" ? "err" : "info");
        } else if (msg.event === "config_updated") {
          state.traps = msg.data.traps || [];
          state.config = msg.data.config || {};
          renderTraps();
        } else if (msg.event === "cleared") {
          loadAll();
        }
      } catch {}
    };
    ws.onclose = () => {
      $("wsDot").className = "dot off";
      $("statusText").textContent = "OFFLINE";
      setTimeout(connectWS, 3000);
    };
  }

  $("btnToggleIdentity").addEventListener("click", () => {
    const panel = $("identityPanel");
    const hidden = panel.classList.toggle("hidden");
    $("btnToggleIdentity").textContent = hidden ? "Server identity ▾" : "Hide identity ▴";
  });

  $("filterService")?.addEventListener("change", renderLog);

  document.body.addEventListener("change", async (e) => {
    const inp = e.target.closest("[data-trap]");
    if (!inp) return;
    const trapId = inp.dataset.trap;
    const enabled = inp.checked;
    try {
      const res = await api("/api/config", {
        method: "PATCH",
        body: JSON.stringify({ traps_enabled: { [trapId]: enabled } }),
      });
      state.traps = res.traps || [];
      renderTraps();
      notify(`${trapId.toUpperCase()} trap turned ${enabled ? "ON" : "OFF"}`, enabled ? "ok" : "info");
    } catch (err) {
      inp.checked = !enabled;
      showMsg("tgMsg", err.message, false);
    }
  });

  $("btnSaveTg").addEventListener("click", async () => {
    try {
      const res = await api("/api/config", {
        method: "PATCH",
        body: JSON.stringify({
          telegram_enabled: $("tgEnabled").checked,
          telegram_bot_token: $("tgToken").value.trim(),
          telegram_chat_id: $("tgChatId").value.trim(),
        }),
      });
      state.config = res.config;
      $("tgToken").value = "";
      renderConfig();
      showMsg("tgMsg", "Telegram settings saved.", true);
    } catch (err) {
      showMsg("tgMsg", err.message, false);
    }
  });

  $("btnTestTg").addEventListener("click", async () => {
    $("btnTestTg").disabled = true;
    try {
      const res = await api("/api/telegram/test", {
        method: "POST",
        body: JSON.stringify({
          telegram_bot_token: $("tgToken").value.trim(),
          telegram_chat_id: $("tgChatId").value.trim(),
        }),
      });
      showMsg("tgMsg", res.message || "Test alert sent.", true);
    } catch (err) {
      showMsg("tgMsg", `Error: ${err.message}`, false);
    } finally {
      $("btnTestTg").disabled = false;
    }
  });

  $("btnSaveIdentity").addEventListener("click", async () => {
    try {
      const res = await api("/api/config", {
        method: "PATCH",
        body: JSON.stringify({
          server_hostname: $("cfgHostname").value.trim(),
          ssh_banner: $("cfgSshBanner").value.trim(),
          web_portal_title: $("cfgWebTitle").value.trim(),
          web_portal_subtitle: $("cfgWebSubtitle").value.trim(),
        }),
      });
      state.config = res.config;
      renderConfig();
      showMsg("idMsg", "Live identity updated!", true);
    } catch (err) {
      showMsg("idMsg", err.message, false);
    }
  });

  $("btnClear").addEventListener("click", async () => {
    await api("/api/clear", { method: "DELETE" });
    await loadAll();
    notify("Intrusion log cleared", "info");
  });

  // Light / Dark Theme toggle with circular light-wave animation from the bulb!
  if (localStorage.getItem("honeywire_theme") === "light") {
    document.body.classList.add("light");
  }
  $("btnTheme").addEventListener("click", (e) => {
    const btn = $("btnTheme");
    const rect = btn.getBoundingClientRect();
    const x = rect.left + rect.width / 2;
    const y = rect.top + rect.height / 2;
    const maxRadius = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));
    const goingLight = !document.body.classList.contains("light");

    const applyTheme = () => {
      document.body.classList.toggle("light", goingLight);
      localStorage.setItem("honeywire_theme", goingLight ? "light" : "dark");
    };

    if (!document.startViewTransition) {
      applyTheme();
      notify(goingLight ? "Light mode on" : "Dark mode on", "info");
      return;
    }

    document.body.classList.toggle("theme-collapsing", !goingLight);
    const transition = document.startViewTransition(applyTheme);
    transition.ready.then(() => {
      const clip = goingLight
        ? [`circle(0px at ${x}px ${y}px)`, `circle(${maxRadius}px at ${x}px ${y}px)`]
        : [`circle(${maxRadius}px at ${x}px ${y}px)`, `circle(0px at ${x}px ${y}px)`];
      document.documentElement.animate(
        { clipPath: clip },
        {
          duration: 520,
          easing: "cubic-bezier(0.22, 1, 0.36, 1)",
          pseudoElement: goingLight ? "::view-transition-new(root)" : "::view-transition-old(root)",
        }
      );
    });
    transition.finished.finally(() => {
      document.body.classList.remove("theme-collapsing");
      notify(goingLight ? "Light mode on" : "Dark mode on", "info");
    });
  });

  loadAll();
  connectWS();
})();
