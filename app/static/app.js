(() => {
  "use strict";

  let csrf = "";
  let appState = null;
  let editingId = null;
  let refreshTimer = null;

  const $ = (sel) => document.querySelector(sel);
  const field = (form, name) => form.elements[name];
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[ch]));

  function toast(msg) {
    const el = $("#toast");
    el.textContent = msg;
    el.hidden = false;
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.hidden = true; }, 3500);
  }

  async function api(path, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    let body = opts.body;
    if (body && typeof body !== "string" && !(body instanceof Blob)) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(body);
    }
    if (opts.method && opts.method !== "GET") headers["X-CSRF"] = csrf;
    const res = await fetch(path, { method: opts.method || "GET", headers, body, credentials: "same-origin" });
    let data = {};
    try { data = await res.json(); } catch (_) {}
    if (!res.ok) {
      if (res.status === 401 && path !== "/api/login") { showLogin(); }
      throw new Error(data.error || ("Помилка HTTP " + res.status));
    }
    return data;
  }

  function showView(name) {
    $("#setup-view").hidden = name !== "setup";
    $("#login-view").hidden = name !== "login";
    $("#app-view").hidden = name !== "app";
    $("#topbar").hidden = name !== "app";
  }

  function showLogin() {
    appState = null;
    showView("login");
  }

  function setTab(tab) {
    document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    $("#tab-clients").hidden = tab !== "clients";
    $("#tab-server").hidden = tab !== "server";
    if (tab === "server" && appState) fillSettings();
  }

  function fmtTime(ts) {
    if (!ts) return "";
    try { return new Date(ts * 1000).toLocaleString("uk-UA"); } catch (_) { return String(ts); }
  }

  function fmtBytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return n + " Б";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " КБ";
    if (n < 1024 * 1024 * 1024) return (n / 1024 / 1024).toFixed(1) + " МБ";
    return (n / 1024 / 1024 / 1024).toFixed(2) + " ГБ";
  }

  function renderClients() {
    const clients = appState.clients;
    const tbody = $("#clients-body");
    $("#no-clients").hidden = clients.length > 0;
    tbody.innerHTML = clients.map((c) => {
      const stateBadge = !c.enabled
        ? '<span class="badge">Вимкнено</span>'
        : (c.online ? '<span class="badge blue">Онлайн</span>' : '<span class="badge">Увімкнено · офлайн</span>');
      const stale = c.stale ? '<div><span class="badge orange">Завантажте конфіг</span></div>' : "";
      const last = c.last_handshake
        ? `<div class="subline">Останній handshake: ${esc(fmtTime(c.last_handshake))}</div>` : "";
      const traffic = (c.rx || c.tx)
        ? `<div class="subline">↑ ${esc(fmtBytes(c.tx))} · ↓ ${esc(fmtBytes(c.rx))}</div>` : "";
      const lan = c.lans.length ? `<div class="subline">LAN: ${esc(c.lans.join(", "))}</div>` : "";
      const p2pLan = c.p2p_lans.length ? `<div class="subline">P2P LAN: ${esc(c.p2p_lans.join(", "))}</div>` : "";
      const dl = c.type === "mikrotik"
        ? `<a class="btn small" href="/api/clients/${c.id}/mikrotik.rsc" data-dl>MikroTik .rsc</a>`
        : `<a class="btn small" href="/api/clients/${c.id}/config" data-dl>Конфіг .conf</a>
           <button type="button" class="btn small" data-act="qr" data-id="${c.id}">QR</button>`;
      return `<tr>
        <td><strong>${esc(c.name)}</strong><div class="subline">${c.type === "mikrotik" ? "MikroTik" : "Пристрій"}</div></td>
        <td><span class="badge ${c.profile === "both" ? "blue" : ""}">${esc(c.profile_title)}</span>${lan}${p2pLan}</td>
        <td class="ip">${esc(c.ip)}</td>
        <td>${stateBadge}${stale}${last}${traffic}</td>
        <td><div class="actions">
          ${dl}
          <button type="button" class="btn small" data-act="edit" data-id="${c.id}">Редагувати</button>
          <button type="button" class="btn small" data-act="toggle" data-id="${c.id}">${c.enabled ? "Вимкнути" : "Увімкнути"}</button>
          <button type="button" class="btn small warn" data-act="delete" data-id="${c.id}">Видалити</button>
        </div></td>
      </tr>`;
    }).join("");
  }

  function renderStatus() {
    const rt = appState.runtime || {};
    const errs = Object.values(rt.errors || {});
    const rows = [
      ["TUN (/dev/net/tun)", rt.tun ? "є" : "немає", !rt.tun],
      ["WireGuard", rt.wg_running ? "працює" : "не запущено", !rt.wg_running],
      ["ip_forward", rt.ip_forward === "1" ? "увімкнено" : "вимкнено (" + (rt.ip_forward || "?") + ")", rt.ip_forward !== "1"],
      ["WAN-інтерфейс", rt.wan_iface || "не визначено", !rt.wan_iface],
    ];
    let html = rows.map(([k, v, bad]) =>
      `<div class="status-line"><span>${esc(k)}</span><span class="badge ${bad ? "orange" : "blue"}">${esc(v)}</span></div>`
    ).join("");
    if (errs.length) {
      html += '<h3 class="mt">Помилки</h3><div class="error">' + errs.map(esc).join("<br>") + "</div>";
    }
    $("#status-box").innerHTML = html;
    const banner = $("#banner");
    const msgs = errs.slice();
    if (!rt.tun) msgs.push("Немає /dev/net/tun: завантажте tun.ko на хості й пробросьте пристрій у контейнер.");
    banner.hidden = msgs.length === 0;
    banner.innerHTML = msgs.map(esc).join("<br>");
  }

  function fillSettings() {
    const s = appState.server;
    const f = $("#settings-form");
    field(f, "endpoint").value = s.endpoint || "";
    field(f, "port").value = s.port || 51820;
    field(f, "dns").value = s.dns || "8.8.8.8";
    field(f, "wan_iface").value = s.wan_iface || "auto";
  }

  async function loadState(quiet) {
    try {
      appState = await api("/api/state");
      renderClients();
      renderStatus();
      fillSettings();
    } catch (e) {
      if (!quiet) toast(e.message);
    }
  }

  function resetClientForm() {
    const f = $("#client-form");
    f.reset();
    field(f, "name").value = "";
    field(f, "type").value = "device";
    field(f, "lans").value = "";
    $("#perm-internet").checked = false;
    $("#perm-p2p").checked = false;
    $("#client-error").hidden = true;
    $("#p2p-lans-list").innerHTML = "";
  }

  function renderP2PLans(selected) {
    const wrap = $("#p2p-lans-list");
    const items = (appState.site_lans || []).filter((s) => s.owner_id !== editingId);
    if (!items.length) {
      wrap.innerHTML = '<span class="muted small">Немає інших підмереж за MikroTik.</span>';
      return;
    }
    wrap.innerHTML = items.map((s) => {
      const checked = selected.includes(s.cidr) ? "checked" : "";
      return `<label class="check"><input type="checkbox" value="${esc(s.cidr)}" ${checked}> <span><code>${esc(s.cidr)}</code> <span class="muted">(${esc(s.owner)})</span></span></label>`;
    }).join("");
  }

  function updateClientFormHints() {
    const f = $("#client-form");
    const type = field(f, "type").value;
    const internet = $("#perm-internet").checked;
    const p2p = $("#perm-p2p").checked;
    $("#mikrotik-fields").hidden = type !== "mikrotik";
    $("#p2p-lans-wrap").hidden = !p2p;
    let hint = "Оберіть хоча б один доступ.";
    if (internet && p2p) hint = "Профіль: Інтернет + клієнти — пул 10.20.10.0/24 (усі адреси й P2P).";
    else if (internet) hint = "Профіль: Тільки інтернет — пул 10.20.20.0/24 (усе за сервером, без P2P).";
    else if (p2p) hint = "Профіль: Тільки клієнти — пул 10.20.30.0/24 (лише WG-клієнти та обрані LAN).";
    if (type === "mikrotik" && field(f, "lans").value.trim() && !p2p) {
      hint += " MikroTik із LAN-підмережами потребує доступу «Клієнти».";
    }
    $("#profile-hint").textContent = hint;
  }

  function openClientModal(client) {
    editingId = client ? client.id : null;
    resetClientForm();
    const f = $("#client-form");
    $("#client-modal-title").textContent = client ? "Редагувати клієнта" : "Новий клієнт";
    const ipHint = $("#edit-ip-hint");
    if (client) {
      field(f, "name").value = client.name;
      field(f, "type").value = client.type;
      field(f, "lans").value = client.lans.join("\n");
      $("#perm-internet").checked = client.internet;
      $("#perm-p2p").checked = client.p2p;
      ipHint.textContent = "Поточний IP: " + client.ip + ". Якщо змінити набір доступів, IP зміниться на вільний у новому пулі — конфіг треба буде завантажити заново.";
      ipHint.hidden = false;
    } else {
      ipHint.hidden = true;
    }
    renderP2PLans(client ? client.p2p_lans : []);
    updateClientFormHints();
    $("#modal").hidden = false;
    field(f, "name").focus();
  }

  function closeClientModal() { $("#modal").hidden = true; editingId = null; }

  function openQr(client) {
    $("#qr-title").textContent = "QR: " + client.name;
    const box = $("#qr-box");
    box.innerHTML = "";
    const img = document.createElement("img");
    img.alt = "QR-код WireGuard для " + client.name;
    img.src = "/api/clients/" + client.id + "/qr.svg?t=" + Date.now();
    img.addEventListener("load", () => { loadState(true); });
    img.addEventListener("error", () => { box.innerHTML = '<div class="error">Не вдалося згенерувати QR</div>'; });
    box.appendChild(img);
    $("#qr-modal").hidden = false;
  }

  async function onClientsClick(ev) {
    const dl = ev.target.closest("a[data-dl]");
    if (dl) {
      setTimeout(() => loadState(true), 900);
      return;
    }
    const btn = ev.target.closest("button[data-act]");
    if (!btn) return;
    const id = btn.dataset.id;
    const client = appState.clients.find((c) => c.id === id);
    if (!client) return;
    const act = btn.dataset.act;
    if (act === "edit") return openClientModal(client);
    if (act === "qr") return openQr(client);
    if (act === "toggle") {
      try {
        await api("/api/clients/" + id + "/toggle", { method: "POST", body: { enabled: !client.enabled } });
        toast(client.enabled ? "Клієнта вимкнено" : "Клієнта увімкнено");
        await loadState();
      } catch (e) { toast(e.message); }
      return;
    }
    if (act === "delete") {
      if (!confirm("Видалити клієнта «" + client.name + "»? Ключі, конфіг та IP буде видалено без можливості відновлення.")) return;
      try {
        await api("/api/clients/" + id, { method: "DELETE" });
        toast("Клієнта видалено");
        await loadState();
      } catch (e) { toast(e.message); }
    }
  }

  async function onSubmitClient(ev) {
    ev.preventDefault();
    const f = ev.target;
    const err = $("#client-error");
    err.hidden = true;
    const internet = $("#perm-internet").checked;
    const p2p = $("#perm-p2p").checked;
    if (!internet && !p2p) {
      err.textContent = "Оберіть хоча б один доступ: інтернет або клієнти.";
      err.hidden = false;
      return;
    }
    const p2pLans = Array.from(f.querySelectorAll("#p2p-lans-list input:checked")).map((i) => i.value);
    const type = field(f, "type").value;
    const payload = {
      name: field(f, "name").value.trim(),
      type,
      internet,
      p2p,
      lans: type === "mikrotik" ? field(f, "lans").value.split(/\n+/).map((s) => s.trim()).filter(Boolean) : [],
      p2p_lans: p2p ? p2pLans : [],
    };
    try {
      if (editingId) {
        await api("/api/clients/" + editingId, { method: "PUT", body: payload });
        toast("Клієнта оновлено");
      } else {
        await api("/api/clients", { method: "POST", body: payload });
        toast("Клієнта створено. Завантажте конфіг.");
      }
      closeClientModal();
      await loadState();
    } catch (e) {
      err.textContent = e.message;
      err.hidden = false;
    }
  }

  async function onSubmitSetup(ev) {
    ev.preventDefault();
    const f = ev.target;
    const err = $("#setup-error");
    err.hidden = true;
    const payload = {
      username: field(f, "username").value.trim(),
      password: field(f, "password").value,
      endpoint: field(f, "endpoint").value.trim(),
      port: Number(field(f, "port").value),
      subnet: field(f, "subnet").value.trim(),
      dns: field(f, "dns").value.trim(),
      wan_iface: field(f, "wan_iface").value.trim() || "auto",
    };
    try {
      const res = await api("/api/setup", { method: "POST", body: payload });
      csrf = res.csrf || "";
      $("#user-label").textContent = res.user || "";
      showView("app");
      setTab("clients");
      startRefresh();
      await loadState();
    } catch (e) {
      err.textContent = e.message;
      err.hidden = false;
    }
  }

  async function onSubmitLogin(ev) {
    ev.preventDefault();
    const f = ev.target;
    const err = $("#login-error");
    err.hidden = true;
    try {
      const res = await api("/api/login", { method: "POST", body: {
        username: field(f, "username").value.trim(), password: field(f, "password").value
      }});
      csrf = res.csrf || "";
      $("#user-label").textContent = res.user || "";
      $("#login-form").reset();
      showView("app");
      setTab("clients");
      startRefresh();
      await loadState();
    } catch (e) {
      err.textContent = e.message;
      err.hidden = false;
    }
  }

  function startRefresh() {
    if (refreshTimer) return;
    refreshTimer = setInterval(() => {
      if (appState && $("#modal").hidden && $("#qr-modal").hidden &&
          !$("#tab-clients").hidden && !document.hidden) {
        loadState(true);
      }
    }, 15000);
  }

  async function init() {
    $("#setup-form").addEventListener("submit", onSubmitSetup);
    $("#login-form").addEventListener("submit", onSubmitLogin);
    $("#client-form").addEventListener("submit", onSubmitClient);
    $("#clients-body").addEventListener("click", onClientsClick);
    $("#new-client-btn").addEventListener("click", () => openClientModal(null));
    $("#client-cancel").addEventListener("click", closeClientModal);
    $("#qr-close").addEventListener("click", () => { $("#qr-modal").hidden = true; });
    document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => setTab(b.dataset.tab)));
    field($("#client-form"), "type").addEventListener("change", updateClientFormHints);
    field($("#client-form"), "lans").addEventListener("input", updateClientFormHints);
    $("#perm-internet").addEventListener("change", updateClientFormHints);
    $("#perm-p2p").addEventListener("change", updateClientFormHints);
    $("#modal").addEventListener("click", (e) => { if (e.target.id === "modal") closeClientModal(); });
    $("#qr-modal").addEventListener("click", (e) => { if (e.target.id === "qr-modal") $("#qr-modal").hidden = true; });

    $("#logout-btn").addEventListener("click", async () => {
      try { await api("/api/logout", { method: "POST", body: {} }); } catch (_) {}
      csrf = "";
      showLogin();
    });

    $("#settings-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const f = ev.target;
      try {
        await api("/api/settings", { method: "POST", body: {
          endpoint: field(f, "endpoint").value.trim(),
          port: Number(field(f, "port").value),
          dns: field(f, "dns").value.trim(),
          wan_iface: field(f, "wan_iface").value.trim() || "auto",
        }});
        toast("Налаштування збережено");
        await loadState();
      } catch (e) { toast(e.message); }
    });

    $("#password-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const f = ev.target;
      try {
        await api("/api/password", { method: "POST", body: {
          current: field(f, "current").value, new: field(f, "new").value,
        }});
        f.reset();
        toast("Пароль змінено");
      } catch (e) { toast(e.message); }
    });

    try {
      const st = await api("/api/status");
      if (!st.configured) {
        showView("setup");
      } else if (!st.authenticated) {
        showView("login");
      } else {
        csrf = st.csrf || "";
        $("#user-label").textContent = st.user || "";
        showView("app");
        setTab("clients");
        startRefresh();
        await loadState();
      }
    } catch (e) {
      showView("login");
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
