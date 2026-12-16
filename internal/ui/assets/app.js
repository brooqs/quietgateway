(() => {
  "use strict";

  const state = {
    user: null,
    hosts: [],
    certificates: [],
    acmeConfigured: false,
    activeSection: "hosts",
    editingHostID: null,
    passwordChangeRequired: false,
    importFile: null,
    importPreview: null,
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
    changePasswordButton: document.querySelector("#changePasswordButton"),
    userSummary: document.querySelector("#userSummary"),
    navHosts: document.querySelector("#navHosts"),
    navCertificates: document.querySelector("#navCertificates"),
    pageTitle: document.querySelector("#pageTitle"),
    hostsSection: document.querySelector("#hostsSection"),
    certificatesSection: document.querySelector("#certificatesSection"),
    importNpmButton: document.querySelector("#importNpmButton"),
    addHostButton: document.querySelector("#addHostButton"),
    addFirstHostButton: document.querySelector("#addFirstHostButton"),
    importDialog: document.querySelector("#importDialog"),
    importFormError: document.querySelector("#importFormError"),
    importStepSelect: document.querySelector("#importStepSelect"),
    importStepReview: document.querySelector("#importStepReview"),
    importFile: document.querySelector("#importFile"),
    previewImportButton: document.querySelector("#previewImportButton"),
    cancelImportButton: document.querySelector("#cancelImportButton"),
    closeImportDialogButton: document.querySelector("#closeImportDialogButton"),
    backImportButton: document.querySelector("#backImportButton"),
    commitImportButton: document.querySelector("#commitImportButton"),
    importSummary: document.querySelector("#importSummary"),
    importSelectAll: document.querySelector("#importSelectAll"),
    importSelectionCount: document.querySelector("#importSelectionCount"),
    importCandidatesBody: document.querySelector("#importCandidatesBody"),
    hostsLoading: document.querySelector("#hostsLoading"),
    hostsEmpty: document.querySelector("#hostsEmpty"),
    hostsTableWrap: document.querySelector("#hostsTableWrap"),
    hostsBody: document.querySelector("#hostsBody"),
    addCertificateButton: document.querySelector("#addCertificateButton"),
    addFirstCertificateButton: document.querySelector("#addFirstCertificateButton"),
    certsLoading: document.querySelector("#certsLoading"),
    certsEmpty: document.querySelector("#certsEmpty"),
    certsTableWrap: document.querySelector("#certsTableWrap"),
    certsBody: document.querySelector("#certsBody"),
    acmeNotice: document.querySelector("#acmeNotice"),
    certDialog: document.querySelector("#certDialog"),
    certForm: document.querySelector("#certForm"),
    certDialogTitle: document.querySelector("#certDialogTitle"),
    closeCertDialogButton: document.querySelector("#closeCertDialogButton"),
    cancelCertButton: document.querySelector("#cancelCertButton"),
    certFormError: document.querySelector("#certFormError"),
    saveCertButton: document.querySelector("#saveCertButton"),
    certName: document.querySelector("#certName"),
    certDomains: document.querySelector("#certDomains"),
    certEmail: document.querySelector("#certEmail"),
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
    hostCertificate: document.querySelector("#hostCertificate"),
    forceSSL: document.querySelector("#forceSSL"),
    hostEnabled: document.querySelector("#hostEnabled"),
    addHeaderButton: document.querySelector("#addHeaderButton"),
    customHeadersList: document.querySelector("#customHeadersList"),
    advancedConfig: document.querySelector("#advancedConfig"),
    passwordDialog: document.querySelector("#passwordDialog"),
    passwordForm: document.querySelector("#passwordForm"),
    passwordDialogTitle: document.querySelector("#passwordDialogTitle"),
    passwordRequirementNotice: document.querySelector("#passwordRequirementNotice"),
    cancelPasswordButton: document.querySelector("#cancelPasswordButton"),
    passwordFormError: document.querySelector("#passwordFormError"),
    savePasswordButton: document.querySelector("#savePasswordButton"),
    currentPassword: document.querySelector("#currentPassword"),
    newPassword: document.querySelector("#newPassword"),
    confirmPassword: document.querySelector("#confirmPassword"),
    nginxStatus: document.querySelector("#nginxStatus"),
    nginxStatusDetail: document.querySelector("#nginxStatusDetail"),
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
    const isFormData = typeof FormData !== "undefined" && options.body instanceof FormData;
    const request = {
      credentials: "same-origin",
      ...options,
      headers: {
        Accept: "application/json",
        ...(options.body && !isFormData ? { "Content-Type": "application/json" } : {}),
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
      if (response.status === 401 && path !== "/api/auth/login") {
        showLogin();
      }
      if (error.code === "password_change_required") {
        state.passwordChangeRequired = true;
        openPasswordDialog(true);
      }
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
    state.certificates = [];
    state.acmeConfigured = false;
    state.activeSection = "hosts";
    state.passwordChangeRequired = false;
    elements.dashboardView.hidden = true;
    elements.loginView.hidden = false;
    elements.loginPassword.value = "";
    if (elements.hostDialog.open) elements.hostDialog.close();
    if (elements.certDialog.open) elements.certDialog.close();
    if (elements.importDialog.open) elements.importDialog.close();
    if (elements.passwordDialog.open) elements.passwordDialog.close();
    resetImportDialog();
    elements.passwordForm.reset();
    elements.certForm.reset();
    setPasswordError("");
    setCertError("");
    window.setTimeout(() => elements.loginEmail.focus(), 0);
  }

  function showSection(section) {
    state.activeSection = section === "certificates" ? "certificates" : "hosts";
    const showingCertificates = state.activeSection === "certificates";
    elements.hostsSection.hidden = showingCertificates;
    elements.certificatesSection.hidden = !showingCertificates;
    elements.navHosts.classList.toggle("nav__item--active", !showingCertificates);
    elements.navCertificates.classList.toggle("nav__item--active", showingCertificates);
    elements.pageTitle.textContent = showingCertificates ? "Sertifikalar" : "Proxy Host'ları";
  }

  function showDashboard() {
    elements.loginView.hidden = true;
    elements.dashboardView.hidden = false;
    elements.userSummary.textContent = state.user?.email || "";
    showSection("hosts");
  }

  async function loadAll() {
    await Promise.all([loadHosts(), loadCertificates(), loadNginxStatus()]);
  }

  function setLoginError(message) {
    elements.loginError.textContent = message || "";
    elements.loginError.hidden = !message;
  }

  function setFormError(message) {
    elements.hostFormError.textContent = message || "";
    elements.hostFormError.hidden = !message;
  }

  function setPasswordError(message) {
    elements.passwordFormError.textContent = message || "";
    elements.passwordFormError.hidden = !message;
  }

  function setCertError(message) {
    elements.certFormError.textContent = message || "";
    elements.certFormError.hidden = !message;
  }

  function setImportError(message) {
    elements.importFormError.textContent = message || "";
    elements.importFormError.hidden = !message;
  }

  function resetImportDialog() {
    state.importFile = null;
    state.importPreview = null;
    elements.importFile.value = "";
    setImportError("");
    elements.importStepSelect.hidden = false;
    elements.importStepReview.hidden = true;
    elements.importCandidatesBody.replaceChildren();
    elements.importSummary.replaceChildren();
    elements.previewImportButton.disabled = false;
    elements.previewImportButton.textContent = "Veritabanını Oku";
    elements.commitImportButton.disabled = false;
    elements.commitImportButton.textContent = "Seçilenleri İçe Aktar";
  }

  function openImportDialog() {
    resetImportDialog();
    elements.importDialog.showModal();
  }

  function closeImportDialog() {
    if (elements.importDialog.open) elements.importDialog.close();
    resetImportDialog();
  }

  function openPasswordDialog(required = false) {
    state.passwordChangeRequired = required;
    elements.passwordForm.reset();
    setPasswordError("");
    elements.passwordRequirementNotice.hidden = !required;
    elements.cancelPasswordButton.hidden = required;
    elements.passwordDialogTitle.textContent = required
      ? "Devam etmek için parolanı değiştir"
      : "Parolayı değiştir";
    if (!elements.passwordDialog.open) elements.passwordDialog.showModal();
    window.setTimeout(() => elements.currentPassword.focus(), 0);
  }

  function closePasswordDialog() {
    if (state.passwordChangeRequired) return;
    elements.passwordDialog.close();
    elements.passwordForm.reset();
    setPasswordError("");
  }

  async function savePassword(event) {
    event.preventDefault();
    setPasswordError("");

    const currentPassword = elements.currentPassword.value;
    const newPassword = elements.newPassword.value;
    const confirmation = elements.confirmPassword.value;
    if (newPassword.length < 12) {
      setPasswordError("Yeni parola en az 12 karakter olmalıdır.");
      return;
    }
    if (newPassword !== confirmation) {
      setPasswordError("Yeni parolalar birbiriyle eşleşmiyor.");
      return;
    }
    if (newPassword === currentPassword) {
      setPasswordError("Yeni parola mevcut paroladan farklı olmalıdır.");
      return;
    }

    elements.savePasswordButton.disabled = true;
    elements.savePasswordButton.textContent = "Değiştiriliyor...";
    try {
      const payload = await api("/api/auth/password", {
        method: "POST",
        body: JSON.stringify({ currentPassword, newPassword }),
      });
      state.user = payload.user;
      state.passwordChangeRequired = false;
      elements.passwordDialog.close();
      elements.passwordForm.reset();
      showDashboard();
      await loadAll();
      showToast("Parolan başarıyla değiştirildi.", "success");
    } catch (error) {
      setPasswordError(error.message);
    } finally {
      elements.savePasswordButton.disabled = false;
      elements.savePasswordButton.textContent = "Parolayı değiştir";
    }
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
      if (state.user?.mustChangePassword) {
        openPasswordDialog(true);
        return;
      }
      showDashboard();
      await loadAll();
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

  function backToImportSelect() {
    state.importPreview = null;
    setImportError("");
    elements.importStepReview.hidden = true;
    elements.importStepSelect.hidden = false;
    elements.importCandidatesBody.replaceChildren();
    elements.importSummary.replaceChildren();
  }

  function updateImportSelection() {
    const boxes = Array.from(elements.importCandidatesBody.querySelectorAll(".import-checkbox:not(:disabled)"));
    const selected = boxes.filter((box) => box.checked).length;
    elements.importSelectionCount.textContent = `${selected} / ${boxes.length} host seçildi`;
    elements.commitImportButton.disabled = selected === 0;
    elements.commitImportButton.textContent = `Seçilenleri İçe Aktar (${selected})`;
    elements.importSelectAll.disabled = boxes.length === 0;
    elements.importSelectAll.checked = boxes.length > 0 && selected === boxes.length;
    elements.importSelectAll.indeterminate = selected > 0 && selected < boxes.length;
  }

  function renderImportPreview() {
    const report = state.importPreview || {};
    const hosts = Array.isArray(report.hosts) ? report.hosts : [];
    elements.importSummary.replaceChildren();
    const summaryItems = [
      `Aktif host: ${report.hostsScanned ?? hosts.length}`,
      `Seçilebilir: ${hosts.filter((host) => host.importable).length}`,
      `Hazır sertifika: ${report.certificatesImported ?? 0}`,
      `Yenileme bekleyen sertifika: ${report.certificatesPending ?? 0}`,
    ];
    for (const text of summaryItems) {
      const item = document.createElement("span");
      item.className = "import-summary__item";
      item.textContent = text;
      elements.importSummary.append(item);
    }
    elements.importCandidatesBody.replaceChildren();

    for (const host of hosts) {
      const row = document.createElement("tr");
      if (!host.importable) row.classList.add("import-row--disabled");

      const selectCell = document.createElement("td");
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.className = "import-checkbox";
      checkbox.dataset.hostId = String(host.id);
      checkbox.disabled = !host.importable;
      checkbox.checked = Boolean(host.importable);
      checkbox.setAttribute("aria-label", `${host.name} host'unu içe aktar`);
      checkbox.addEventListener("change", updateImportSelection);
      selectCell.append(checkbox);

      const hostCell = document.createElement("td");
      const hostName = document.createElement("span");
      hostName.className = "cell-title";
      hostName.textContent = host.name;
      const hostMeta = document.createElement("span");
      hostMeta.className = "cell-subtitle";
      hostMeta.textContent = `#${host.id}${host.enabled ? "" : " · pasif"}`;
      const domainList = document.createElement("div");
      domainList.className = "domain-list import-domains";
      for (const domain of host.domainNames || []) {
        const chip = document.createElement("span");
        chip.className = "domain-chip";
        chip.textContent = domain;
        domainList.append(chip);
      }
      hostCell.append(hostName, hostMeta, domainList);

      const forwardCell = document.createElement("td");
      const forward = document.createElement("span");
      forward.className = "cell-title";
      forward.textContent = `${host.forwardScheme}://${host.forwardHost}:${host.forwardPort}`;
      const forwardMeta = document.createElement("span");
      forwardMeta.className = "cell-subtitle";
      forwardMeta.textContent = host.webSocketEnabled ? "WebSocket etkin" : "";
      forwardCell.append(forward, forwardMeta);

      const sslCell = document.createElement("td");
      if (host.certificateAvailable) {
        const ssl = document.createElement("span");
        ssl.className = "status status--success";
        ssl.textContent = host.certificateName || `Sertifika #${host.certificateId}`;
        sslCell.append(ssl);
        if (host.forceSSL) {
          const redirect = document.createElement("span");
          redirect.className = "cell-subtitle";
          redirect.textContent = "HTTP → HTTPS yönlendirme";
          sslCell.append(redirect);
        }
      } else if (host.certificateId) {
        const ssl = document.createElement("span");
        ssl.className = "status status--warning";
        ssl.textContent = `Sertifika #${host.certificateId}`;
        const sslMeta = document.createElement("span");
        sslMeta.className = "cell-subtitle";
        sslMeta.textContent = "Hazır değil; host SSL'siz alınacak";
        sslCell.append(ssl, sslMeta);
      } else {
        const none = document.createElement("span");
        none.className = "muted";
        none.textContent = "—";
        sslCell.append(none);
      }

      const statusCell = document.createElement("td");
      const status = document.createElement("span");
      if (!host.importable) {
        status.className = "status status--danger";
        status.textContent = "Atlanacak";
        statusCell.append(status);
        if (host.reason) {
          const reason = document.createElement("div");
          reason.className = "import-warning";
          reason.textContent = host.reason;
          statusCell.append(reason);
        }
      } else if (host.warnings && host.warnings.length > 0) {
        status.className = "status status--warning";
        status.textContent = "Uyarıyla alınacak";
        statusCell.append(status);
        const warning = document.createElement("div");
        warning.className = "import-warning";
        warning.textContent = host.warnings.join("\n");
        statusCell.append(warning);
      } else {
        status.className = "status status--success";
        status.textContent = "Hazır";
        statusCell.append(status);
      }

      row.append(selectCell, hostCell, forwardCell, sslCell, statusCell);
      elements.importCandidatesBody.append(row);
    }

    elements.importStepSelect.hidden = true;
    elements.importStepReview.hidden = false;
    updateImportSelection();
  }

  async function previewNPMImport() {
    setImportError("");
    const file = elements.importFile.files[0];
    if (!file) {
      setImportError("Bir Nginx Proxy Manager veritabanı dosyası seçin.");
      return;
    }
    state.importFile = file;
    const formData = new FormData();
    formData.append("file", file, file.name);

    elements.previewImportButton.disabled = true;
    elements.previewImportButton.textContent = "Veritabanı okunuyor...";
    try {
      const report = await api("/api/import-npm/preview", {
        method: "POST",
        body: formData,
      });
      state.importPreview = report;
      renderImportPreview();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setImportError(error.message);
    } finally {
      elements.previewImportButton.disabled = false;
      elements.previewImportButton.textContent = "Veritabanını Oku";
    }
  }

  async function commitNPMImport() {
    setImportError("");
    const selected = Array.from(elements.importCandidatesBody.querySelectorAll(".import-checkbox:not(:disabled):checked"))
      .map((checkbox) => Number(checkbox.dataset.hostId))
      .filter((id) => Number.isInteger(id) && id > 0);
    if (selected.length === 0) {
      setImportError("İçe aktarmak için en az bir host seçin.");
      return;
    }
    const file = state.importFile || elements.importFile.files[0];
    if (!file) {
      setImportError("Dosya bulunamadı; lütfen veritabanını yeniden seçin.");
      return;
    }
    const formData = new FormData();
    formData.append("file", file, file.name);
    formData.append("hostIds", JSON.stringify(selected));

    elements.commitImportButton.disabled = true;
    elements.commitImportButton.textContent = "İçe aktarılıyor...";
    try {
      const result = await api("/api/import-npm/commit", {
        method: "POST",
        body: formData,
      });
      const report = result.report || {};
      closeImportDialog();
      await loadAll();
      const summary = `İçe aktarma tamamlandı: ${report.hostsImported || 0} host, ${report.certificatesImported || 0} hazır sertifika, ${report.certificatesPending || 0} yenileme bekleyen sertifika.`;
      showToast(result.warning ? `${summary} ${result.warning}` : summary, result.warning ? "error" : "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setImportError(error.message);
      elements.commitImportButton.disabled = false;
      elements.commitImportButton.textContent = `Seçilenleri İçe Aktar (${selected.length})`;
    }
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

  async function loadCertificates() {
    elements.certsLoading.hidden = false;
    elements.certsEmpty.hidden = true;
    elements.certsTableWrap.hidden = true;

    try {
      const payload = await api("/api/certificates");
      state.certificates = Array.isArray(payload.items) ? payload.items : [];
      state.acmeConfigured = Boolean(payload.acmeConfigured);
      renderCertificates();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
      elements.certsLoading.hidden = true;
    }
  }

  function formatDateTime(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "—";
    return date.toLocaleString("tr-TR", { dateStyle: "medium", timeStyle: "short" });
  }

  function renderCertificates() {
    elements.certsBody.replaceChildren();
    elements.certsLoading.hidden = true;
    elements.acmeNotice.hidden = state.acmeConfigured;
    elements.certsEmpty.hidden = state.certificates.length !== 0;
    elements.certsTableWrap.hidden = state.certificates.length === 0;

    for (const cert of state.certificates) {
      elements.certsBody.append(createCertificateRow(cert));
    }
  }

  function createCertificateRow(cert) {
    const row = document.createElement("tr");

    const nameCell = document.createElement("td");
    const name = document.createElement("span");
    name.className = "cell-title";
    name.textContent = cert.name;
    const provider = document.createElement("span");
    provider.className = "cell-subtitle";
    provider.textContent = `#${cert.id} · ${cert.provider || "cloudflare"} DNS-01`;
    nameCell.append(name, provider);

    const domainsCell = document.createElement("td");
    const domainList = document.createElement("div");
    domainList.className = "domain-list";
    for (const domain of cert.domains || []) {
      const chip = document.createElement("span");
      chip.className = "domain-chip";
      chip.textContent = domain;
      domainList.append(chip);
    }
    domainsCell.append(domainList);

    const statusCell = document.createElement("td");
    const status = document.createElement("span");
    if (cert.status === "issued") {
      status.className = "status status--success";
      status.textContent = "Hazır";
    } else if (cert.status === "error") {
      status.className = "status status--danger";
      status.textContent = "Hata";
    } else {
      status.className = "status status--warning";
      status.textContent = "Bekliyor";
    }
    statusCell.append(status);
    if (cert.lastError) {
      const errorText = document.createElement("span");
      errorText.className = "cell-subtitle";
      errorText.title = cert.lastError;
      errorText.textContent = cert.lastError.length > 90 ? `${cert.lastError.slice(0, 90)}…` : cert.lastError;
      statusCell.append(errorText);
    }

    const expiryCell = document.createElement("td");
    const expiry = document.createElement("span");
    expiry.className = "cell-title";
    expiry.textContent = cert.notAfter ? formatDateTime(cert.notAfter) : "—";
    const remaining = document.createElement("span");
    remaining.className = "cell-subtitle";
    if (cert.notAfter) {
      const days = Math.ceil((new Date(cert.notAfter).getTime() - Date.now()) / 86400000);
      remaining.textContent = days < 0 ? "Süresi doldu" : `${days} gün kaldı`;
    } else {
      remaining.textContent = "Henüz alınmadı";
    }
    expiryCell.append(expiry, remaining);

    const actionsCell = document.createElement("td");
    const actions = document.createElement("div");
    actions.className = "row-actions";

    const renewButton = document.createElement("button");
    renewButton.type = "button";
    renewButton.className = "icon-button";
    renewButton.title = "Yenile";
    renewButton.setAttribute("aria-label", `${cert.name} sertifikasını yenile`);
    renewButton.textContent = "↻";
    renewButton.addEventListener("click", () => renewCertificate(cert));

    const deleteButton = document.createElement("button");
    deleteButton.type = "button";
    deleteButton.className = "icon-button icon-button--danger";
    deleteButton.title = "Sil";
    deleteButton.setAttribute("aria-label", `${cert.name} sertifikasını sil`);
    deleteButton.textContent = "×";
    deleteButton.addEventListener("click", () => deleteCertificate(cert));

    actions.append(renewButton, deleteButton);
    actionsCell.append(actions);
    row.append(nameCell, domainsCell, statusCell, expiryCell, actionsCell);
    return row;
  }

  function openCertDialog() {
    elements.certForm.reset();
    setCertError("");
    elements.certEmail.value = state.user?.email || "";
    elements.certDialog.showModal();
    window.setTimeout(() => elements.certName.focus(), 0);
  }

  function closeCertDialog() {
    elements.certDialog.close();
    elements.certForm.reset();
    setCertError("");
  }

  async function saveCertificate(event) {
    event.preventDefault();
    setCertError("");
    const domains = elements.certDomains.value
      .split(/[\n,]/)
      .map((domain) => domain.trim())
      .filter(Boolean);
    if (domains.length === 0) {
      setCertError("En az bir domain adı girilmelidir.");
      return;
    }

    elements.saveCertButton.disabled = true;
    elements.saveCertButton.textContent = "Sertifika alınıyor...";
    try {
      await api("/api/certificates", {
        method: "POST",
        body: JSON.stringify({
          name: elements.certName.value.trim(),
          domains,
          email: elements.certEmail.value.trim(),
        }),
      });
      closeCertDialog();
      await loadAll();
      showToast("Sertifika başarıyla alındı.", "success");
    } catch (error) {
      setCertError(error.message);
      await loadCertificates();
    } finally {
      elements.saveCertButton.disabled = false;
      elements.saveCertButton.textContent = "Sertifika Al";
    }
  }

  async function renewCertificate(cert) {
    const confirmed = window.confirm(`"${cert.name}" sertifikası yenilensin mi? Cloudflare DNS doğrulaması kullanılacak.`);
    if (!confirmed) return;
    try {
      const result = await api(`/api/certificates/${cert.id}/renew`, {
        method: "POST",
        body: "{}",
      });
      await loadAll();
      showToast(result.warning || "Sertifika yenilendi.", result.warning ? "error" : "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      await loadCertificates();
      showToast(error.message, "error");
    }
  }

  async function deleteCertificate(cert) {
    const confirmed = window.confirm(`"${cert.name}" sertifikası silinsin mi? Bu işlem geri alınamaz.`);
    if (!confirmed) return;
    try {
      await api(`/api/certificates/${cert.id}`, { method: "DELETE" });
      await loadAll();
      showToast("Sertifika silindi.", "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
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
    if (host.certificateId) {
      const cert = state.certificates.find((item) => item.id === host.certificateId);
      const sslInfo = document.createElement("span");
      sslInfo.className = "cell-subtitle";
      sslInfo.textContent = cert
        ? `SSL: ${cert.name}${host.forceSSL ? " · HTTPS yönlendirme" : ""}`
        : `SSL #${host.certificateId}`;
      statusCell.append(sslInfo);
    }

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

  function addCustomHeaderRow(header = { name: "", value: "" }) {
    const row = document.createElement("div");
    row.className = "header-row";

    const nameInput = document.createElement("input");
    nameInput.type = "text";
    nameInput.className = "header-row__name";
    nameInput.placeholder = "Header adı";
    nameInput.maxLength = 128;
    nameInput.value = header.name || "";
    nameInput.setAttribute("aria-label", "Header adı");

    const valueInput = document.createElement("input");
    valueInput.type = "text";
    valueInput.className = "header-row__value";
    valueInput.placeholder = "Header değeri";
    valueInput.maxLength = 2048;
    valueInput.value = header.value || "";
    valueInput.setAttribute("aria-label", "Header değeri");

    const removeButton = document.createElement("button");
    removeButton.type = "button";
    removeButton.className = "icon-button icon-button--danger";
    removeButton.title = "Header'ı kaldır";
    removeButton.setAttribute("aria-label", "Header'ı kaldır");
    removeButton.textContent = "×";
    removeButton.addEventListener("click", () => row.remove());

    row.append(nameInput, valueInput, removeButton);
    elements.customHeadersList.append(row);
  }

  function collectCustomHeaders() {
    return Array.from(elements.customHeadersList.querySelectorAll(".header-row"))
      .map((row) => ({
        name: row.querySelector(".header-row__name").value.trim(),
        value: row.querySelector(".header-row__value").value.trim(),
      }))
      .filter((header) => header.name || header.value);
  }

  function syncForceSSL() {
    const hasCertificate = Number(elements.hostCertificate.value) > 0;
    elements.forceSSL.disabled = !hasCertificate;
    if (!hasCertificate) elements.forceSSL.checked = false;
  }

  function populateHostCertificateOptions(selectedID) {
    elements.hostCertificate.replaceChildren();
    const none = document.createElement("option");
    none.value = "0";
    none.textContent = "SSL yok (yalnız HTTP)";
    elements.hostCertificate.append(none);
    for (const cert of state.certificates) {
      if (cert.status !== "issued") continue;
      const option = document.createElement("option");
      option.value = String(cert.id);
      option.textContent = `${cert.name} (${(cert.domains || []).join(", ")})`;
      elements.hostCertificate.append(option);
    }
    elements.hostCertificate.value = String(selectedID || 0);
    if (elements.hostCertificate.value !== String(selectedID || 0)) {
      elements.hostCertificate.value = "0";
    }
    syncForceSSL();
  }

  function openHostDialog(host = null) {
    state.editingHostID = host?.id || null;
    elements.hostForm.reset();
    setFormError("");
    elements.customHeadersList.replaceChildren();
    elements.advancedConfig.value = "";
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
      elements.advancedConfig.value = host.advancedConfig || "";
      for (const header of host.customHeaders || []) {
        addCustomHeaderRow(header);
      }
    }
    populateHostCertificateOptions(host?.certificateId || 0);
    elements.forceSSL.checked = Boolean(host?.forceSSL);
    syncForceSSL();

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
      certificateId: Number(elements.hostCertificate.value) || 0,
      forceSSL: elements.forceSSL.checked,
      advancedConfig: elements.advancedConfig.value.trim(),
      customHeaders: collectCustomHeaders(),
    };

    try {
      const isUpdate = state.editingHostID !== null;
      const path = isUpdate ? `/api/proxy-hosts/${state.editingHostID}` : "/api/proxy-hosts";
      const result = await api(path, {
        method: isUpdate ? "PUT" : "POST",
        body: JSON.stringify(payload),
      });

      closeHostDialog();
      await Promise.all([loadHosts(), loadNginxStatus()]);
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
      await Promise.all([loadHosts(), loadNginxStatus()]);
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

  function setNginxStatusDetail(message) {
    const value = String(message || "");
    elements.nginxStatus.title = value;
    elements.nginxStatusDetail.textContent =
      value.length > 1000 ? `${value.slice(0, 1000)}…` : value;
    elements.nginxStatusDetail.hidden = value === "";
  }

  async function loadNginxStatus() {
    elements.nginxStatus.className = "status status--loading";
    elements.nginxStatus.textContent = "Nginx durumu yükleniyor";
    setNginxStatusDetail("");

    try {
      const payload = await api("/api/nginx/status");
      const status = payload.status || {};
      setNginxStatusDetail(status.lastError || "");
      if (!status.managed) {
        elements.nginxStatus.className = "status status--warning";
        elements.nginxStatus.textContent = "Nginx yönetimi kapalı";
        elements.reloadNginxButton.disabled = true;
        return;
      }
      if (!status.binaryAvailable) {
        elements.nginxStatus.className = "status status--danger";
        elements.nginxStatus.textContent = "Nginx bulunamadı";
        elements.reloadNginxButton.disabled = true;
      } else if (!status.includeVerified) {
        elements.nginxStatus.className = "status status--danger";
        elements.nginxStatus.textContent = "Nginx include doğrulanmadı";
        elements.reloadNginxButton.disabled = false;
      } else if (status.ready) {
        elements.nginxStatus.className = "status status--success";
        elements.nginxStatus.textContent = "Nginx hazır";
        elements.reloadNginxButton.disabled = false;
      } else {
        elements.nginxStatus.className = "status status--warning";
        elements.nginxStatus.textContent = "Nginx uyarı var";
        elements.reloadNginxButton.disabled = false;
      }
    } catch (error) {
      elements.nginxStatus.className = "status status--danger";
      elements.nginxStatus.textContent = "Nginx durumu alınamadı";
      setNginxStatusDetail(error.message || "");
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
      await loadNginxStatus();
    }
  }

  elements.loginForm.addEventListener("submit", handleLogin);
  elements.logoutButton.addEventListener("click", handleLogout);
  elements.changePasswordButton.addEventListener("click", () => openPasswordDialog(false));
  elements.passwordForm.addEventListener("submit", savePassword);
  elements.cancelPasswordButton.addEventListener("click", closePasswordDialog);
  elements.navHosts.addEventListener("click", () => showSection("hosts"));
  elements.navCertificates.addEventListener("click", () => showSection("certificates"));
  elements.importNpmButton.addEventListener("click", openImportDialog);
  elements.previewImportButton.addEventListener("click", previewNPMImport);
  elements.commitImportButton.addEventListener("click", commitNPMImport);
  elements.cancelImportButton.addEventListener("click", closeImportDialog);
  elements.closeImportDialogButton.addEventListener("click", closeImportDialog);
  elements.backImportButton.addEventListener("click", backToImportSelect);
  elements.importSelectAll.addEventListener("change", () => {
    const enabled = elements.importSelectAll.checked;
    for (const checkbox of elements.importCandidatesBody.querySelectorAll(".import-checkbox:not(:disabled)")) {
      checkbox.checked = enabled;
    }
    updateImportSelection();
  });
  elements.importFile.addEventListener("change", () => setImportError(""));
  elements.addHostButton.addEventListener("click", () => openHostDialog());
  elements.addFirstHostButton.addEventListener("click", () => openHostDialog());
  elements.addHeaderButton.addEventListener("click", () => addCustomHeaderRow());
  elements.hostForm.addEventListener("submit", saveHost);
  elements.closeHostDialogButton.addEventListener("click", closeHostDialog);
  elements.cancelHostButton.addEventListener("click", closeHostDialog);
  elements.hostCertificate.addEventListener("change", syncForceSSL);
  elements.addCertificateButton.addEventListener("click", openCertDialog);
  elements.addFirstCertificateButton.addEventListener("click", openCertDialog);
  elements.certForm.addEventListener("submit", saveCertificate);
  elements.closeCertDialogButton.addEventListener("click", closeCertDialog);
  elements.cancelCertButton.addEventListener("click", closeCertDialog);
  elements.reloadNginxButton.addEventListener("click", reloadNginx);

  elements.passwordDialog.addEventListener("cancel", (event) => {
    if (state.passwordChangeRequired) event.preventDefault();
  });

  elements.hostDialog.addEventListener("click", (event) => {
    if (event.target === elements.hostDialog) closeHostDialog();
  });

  elements.certDialog.addEventListener("click", (event) => {
    if (event.target === elements.certDialog) closeCertDialog();
  });

  elements.importDialog.addEventListener("click", (event) => {
    if (event.target === elements.importDialog) closeImportDialog();
  });

  async function initialize() {
    try {
      const payload = await api("/api/auth/me");
      state.user = payload.user;
      if (state.user?.mustChangePassword) {
        openPasswordDialog(true);
        return;
      }
      showDashboard();
      await loadAll();
    } catch (_) {
      showLogin();
    }
  }

  initialize();
})();
