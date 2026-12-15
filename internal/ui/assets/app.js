(() => {
  "use strict";

  const state = {
    user: null,
    hosts: [],
    editingHostID: null,
    toastTimer: null,
  };

  const elements = {
    loginView: document.querySelector("#loginView"),
    dashboardView: document.querySelector("#dashboardView"),
    loginForm: document.querySelector("#loginForm"),
    loginEmail: document.querySelector("#loginEmail"),
    loginPassword: document.querySelector("#loginPassword"),
    loginError: document.querySelector("#loginError"),
    loginButton: document.querySelector("#loginButton"),
    logoutButton: document.querySelector("#logoutButton"),
    userSummary: document.querySelector("#userSummary"),
    addHostButton: document.querySelector("#addHostButton"),
    addFirstHostButton: document.querySelector("#addFirstHostButton"),
    hostsLoading: document.querySelector("#hostsLoading"),
    hostsEmpty: document.querySelector("#hostsEmpty"),
    hostsTableWrap: document.querySelector("#hostsTableWrap"),
    hostsBody: document.querySelector("#hostsBody"),
    hostDialog: document.querySelector("#hostDialog"),
    hostForm: document.querySelector("#hostForm"),
    hostDialogTitle: document.querySelector("#hostDialogTitle"),
    closeHostDialogButton: document.querySelector("#closeHostDialogButton"),
    cancelHostButton: document.querySelector("#cancelHostButton"),
    hostFormError: document.querySelector("#hostFormError"),
    saveHostButton: document.querySelector("#saveHostButton"),
    hostName: document.querySelector("#hostName"),
    hostDomains: document.querySelector("#hostDomains"),
    forwardScheme: document.querySelector("#forwardScheme"),
    forwardHost: document.querySelector("#forwardHost"),
    forwardPort: document.querySelector("#forwardPort"),
    websocketEnabled: document.querySelector("#websocketEnabled"),
    hostEnabled: document.querySelector("#hostEnabled"),
    nginxStatus: document.querySelector("#nginxStatus"),
    reloadNginxButton: document.querySelector("#reloadNginxButton"),
    toast: document.querySelector("#toast"),
  };

  class APIError extends Error {
    constructor(message, status, code) {
      super(message);
      this.name = "APIError";
      this.status = status;
      this.code = code;
    }
  }

  async function api(path, options = {}) {
    const request = {
      credentials: "same-origin",
      ...options,
      headers: {
        Accept: "application/json",
        ...(options.body ? { "Content-Type": "application/json" } : {}),
        ...(options.headers || {}),
      },
    };

    let response;
    try {
      response = await fetch(path, request);
    } catch (error) {
      throw new APIError("Sunucuya bağlanılamadı. Bağlantınızı kontrol edin.", 0, "network_error");
    }

    const contentType = response.headers.get("content-type") || "";
    const payload = contentType.includes("application/json")
      ? await response.json().catch(() => ({}))
      : {};

    if (!response.ok) {
      const error = payload.error || {};
      throw new APIError(
        error.message || `İstek başarısız oldu (${response.status}).`,
        response.status,
        error.code || "request_failed",
      );
    }
    return payload;
  }

  function showLogin() {
    state.user = null;
    state.hosts = [];
    elements.dashboardView.hidden = true;
    elements.loginView.hidden = false;
    elements.loginPassword.value = "";
    window.setTimeout(() => elements.loginEmail.focus(), 0);
  }

  function showDashboard() {
    elements.loginView.hidden = true;
    elements.dashboardView.hidden = false;
    elements.userSummary.textContent = state.user?.email || "";
  }

  function setLoginError(message) {
    elements.loginError.textContent = message || "";
    elements.loginError.hidden = !message;
  }

  function setFormError(message) {
    elements.hostFormError.textContent = message || "";
    elements.hostFormError.hidden = !message;
  }

  function showToast(message, type = "info") {
    window.clearTimeout(state.toastTimer);
    elements.toast.textContent = message;
    elements.toast.className = "toast";
    if (type === "error") elements.toast.classList.add("toast--error");
    if (type === "success") elements.toast.classList.add("toast--success");
    elements.toast.hidden = false;
    state.toastTimer = window.setTimeout(() => {
      elements.toast.hidden = true;
    }, 4500);
  }

  async function handleLogin(event) {
    event.preventDefault();
    setLoginError("");
    elements.loginButton.disabled = true;
    elements.loginButton.textContent = "Giriş yapılıyor...";

    try {
      const payload = await api("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          email: elements.loginEmail.value.trim(),
          password: elements.loginPassword.value,
        }),
      });
      state.user = payload.user;
      showDashboard();
      await Promise.all([loadHosts(), loadNginxStatus()]);
    } catch (error) {
      setLoginError(error.message);
    } finally {
      elements.loginButton.disabled = false;
      elements.loginButton.textContent = "Giriş yap";
    }
  }

  async function handleLogout() {
    try {
      await api("/api/auth/logout", { method: "POST", body: "{}" });
    } catch (_) {
      // Clearing the local view is still the safest logout behavior.
    }
    showLogin();
  }

  async function loadHosts() {
    elements.hostsLoading.hidden = false;
    elements.hostsEmpty.hidden = true;
    elements.hostsTableWrap.hidden = true;

    try {
      const payload = await api("/api/proxy-hosts");
      state.hosts = Array.isArray(payload.items) ? payload.items : [];
      renderHosts();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
      elements.hostsLoading.hidden = true;
    }
  }

  function renderHosts() {
    elements.hostsBody.replaceChildren();
    elements.hostsLoading.hidden = true;
    elements.hostsEmpty.hidden = state.hosts.length !== 0;
    elements.hostsTableWrap.hidden = state.hosts.length === 0;

    for (const host of state.hosts) {
      elements.hostsBody.append(createHostRow(host));
    }
  }

  function createHostRow(host) {
    const row = document.createElement("tr");

    const nameCell = document.createElement("td");
    const name = document.createElement("span");
    name.className = "cell-title";
    name.textContent = host.name;
    const target = document.createElement("span");
    target.className = "cell-subtitle";
    target.textContent = `#${host.id}`;
    nameCell.append(name, target);

    const domainsCell = document.createElement("td");
    const domainList = document.createElement("div");
    domainList.className = "domain-list";
    for (const domain of host.domainNames || []) {
      const chip = document.createElement("span");
      chip.className = "domain-chip";
      chip.textContent = domain;
      domainList.append(chip);
    }
    domainsCell.append(domainList);

    const forwardCell = document.createElement("td");
    const forward = document.createElement("span");
    forward.className = "cell-title";
    forward.textContent = `${host.forwardScheme}://${host.forwardHost}:${host.forwardPort}`;
    const websocket = document.createElement("span");
    websocket.className = "cell-subtitle";
    websocket.textContent = host.websocketEnabled ? "WebSocket etkin" : "HTTP/HTTPS";
    forwardCell.append(forward, websocket);

    const statusCell = document.createElement("td");
    const status = document.createElement("span");
    status.className = `status ${host.enabled ? "status--success" : "status--warning"}`;
    status.textContent = host.enabled ? "Aktif" : "Pasif";
    statusCell.append(status);

    const actionsCell = document.createElement("td");
    const actions = document.createElement("div");
    actions.className = "row-actions";

    const editButton = document.createElement("button");
    editButton.type = "button";
    editButton.className = "icon-button";
    editButton.title = "Düzenle";
    editButton.setAttribute("aria-label", `${host.name} host'unu düzenle`);
    editButton.textContent = "✎";
    editButton.addEventListener("click", () => openHostDialog(host));

    const deleteButton = document.createElement("button");
    deleteButton.type = "button";
    deleteButton.className = "icon-button icon-button--danger";
    deleteButton.title = "Sil";
    deleteButton.setAttribute("aria-label", `${host.name} host'unu sil`);
    deleteButton.textContent = "×";
    deleteButton.addEventListener("click", () => deleteHost(host));

    actions.append(editButton, deleteButton);
    actionsCell.append(actions);
    row.append(nameCell, domainsCell, forwardCell, statusCell, actionsCell);
    return row;
  }

  function openHostDialog(host = null) {
    state.editingHostID = host?.id || null;
    elements.hostForm.reset();
    setFormError("");
    elements.hostDialogTitle.textContent = host ? "Proxy Host'u düzenle" : "Yeni Proxy Host";
    elements.hostEnabled.checked = true;

    if (host) {
      elements.hostName.value = host.name || "";
      elements.hostDomains.value = (host.domainNames || []).join("\n");
      elements.forwardScheme.value = host.forwardScheme || "http";
      elements.forwardHost.value = host.forwardHost || "";
      elements.forwardPort.value = host.forwardPort || 80;
      elements.websocketEnabled.checked = Boolean(host.websocketEnabled);
      elements.hostEnabled.checked = Boolean(host.enabled);
    }

    elements.hostDialog.showModal();
    window.setTimeout(() => elements.hostName.focus(), 0);
  }

  function closeHostDialog() {
    elements.hostDialog.close();
    state.editingHostID = null;
    setFormError("");
  }

  async function saveHost(event) {
    event.preventDefault();
    setFormError("");
    elements.saveHostButton.disabled = true;
    elements.saveHostButton.textContent = "Kaydediliyor...";

    const payload = {
      name: elements.hostName.value.trim(),
      domainNames: elements.hostDomains.value
        .split(/[\n,]/)
        .map((domain) => domain.trim())
        .filter(Boolean),
      forwardScheme: elements.forwardScheme.value,
      forwardHost: elements.forwardHost.value.trim(),
      forwardPort: Number(elements.forwardPort.value),
      websocketEnabled: elements.websocketEnabled.checked,
      enabled: elements.hostEnabled.checked,
    };

    try {
      const isUpdate = state.editingHostID !== null;
      const path = isUpdate ? `/api/proxy-hosts/${state.editingHostID}` : "/api/proxy-hosts";
      const result = await api(path, {
        method: isUpdate ? "PUT" : "POST",
        body: JSON.stringify(payload),
      });

      closeHostDialog();
      await loadHosts();
      showToast(
        result.warning || `Proxy Host başarıyla ${isUpdate ? "güncellendi" : "oluşturuldu"}.`,
        result.warning ? "error" : "success",
      );
    } catch (error) {
      setFormError(error.message);
    } finally {
      elements.saveHostButton.disabled = false;
      elements.saveHostButton.textContent = "Kaydet";
    }
  }

  async function deleteHost(host) {
    const confirmed = window.confirm(
      `"${host.name}" proxy host'u silinsin mi? Bu işlem geri alınamaz.`,
    );
    if (!confirmed) return;

    try {
      const result = await api(`/api/proxy-hosts/${host.id}`, { method: "DELETE" });
      await loadHosts();
      showToast(
        result.warning || "Proxy Host silindi.",
        result.warning ? "error" : "success",
      );
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
    }
  }

  async function loadNginxStatus() {
    elements.nginxStatus.className = "status status--loading";
    elements.nginxStatus.textContent = "Nginx durumu yükleniyor";

    try {
      const payload = await api("/api/nginx/status");
      const status = payload.status || {};
      if (!status.managed) {
        elements.nginxStatus.className = "status status--warning";
        elements.nginxStatus.textContent = "Nginx yönetimi kapalı";
        elements.reloadNginxButton.disabled = true;
        return;
      }
      if (status.binaryAvailable) {
        elements.nginxStatus.className = "status status--success";
        elements.nginxStatus.textContent = "Nginx hazır";
        elements.reloadNginxButton.disabled = false;
      } else {
        elements.nginxStatus.className = "status status--danger";
        elements.nginxStatus.textContent = "Nginx bulunamadı";
        elements.reloadNginxButton.disabled = true;
      }
    } catch (error) {
      elements.nginxStatus.className = "status status--danger";
      elements.nginxStatus.textContent = "Nginx durumu alınamadı";
      elements.reloadNginxButton.disabled = true;
    }
  }

  async function reloadNginx() {
    elements.reloadNginxButton.disabled = true;
    try {
      const payload = await api("/api/nginx/reload", { method: "POST", body: "{}" });
      showToast(payload.warning || "Nginx yeniden yüklendi.", payload.warning ? "error" : "success");
      await loadNginxStatus();
    } catch (error) {
      showToast(error.message, "error");
    } finally {
      elements.reloadNginxButton.disabled = false;
    }
  }

  elements.loginForm.addEventListener("submit", handleLogin);
  elements.logoutButton.addEventListener("click", handleLogout);
  elements.addHostButton.addEventListener("click", () => openHostDialog());
  elements.addFirstHostButton.addEventListener("click", () => openHostDialog());
  elements.hostForm.addEventListener("submit", saveHost);
  elements.closeHostDialogButton.addEventListener("click", closeHostDialog);
  elements.cancelHostButton.addEventListener("click", closeHostDialog);
  elements.reloadNginxButton.addEventListener("click", reloadNginx);

  elements.hostDialog.addEventListener("click", (event) => {
    if (event.target === elements.hostDialog) closeHostDialog();
  });

  async function initialize() {
    try {
      const payload = await api("/api/auth/me");
      state.user = payload.user;
      showDashboard();
      await Promise.all([loadHosts(), loadNginxStatus()]);
    } catch (_) {
      showLogin();
    }
  }

  initialize();
})();
