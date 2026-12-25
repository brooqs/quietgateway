(() => {
  "use strict";

  const state = {
    user: null,
    hosts: [],
    certificates: [],
    accessLists: [],
    acmeConfigured: false,
    activeSection: "hosts",
    editingHostID: null,
    editingAccessListID: null,
    passwordChangeRequired: false,
    importFile: null,
    importPreview: null,
    toastTimer: null,
    locales: [],
    localeCache: {},
    locale: "tr",
    localeMeta: { code: "tr", name: "Türkçe", dir: "ltr" },
    messages: {},
    fallbackMessages: {},
    settings: null,
    system: null,
    wireGuardConfig: null,
    wireGuardPeers: [],
    wireGuardSupported: false,
    firewallStatus: null,
    wanConfig: null,
    wanStatus: null,
    wanInterfaces: [],
    headscaleStatus: null,
    headscaleOverview: null,
    headscaleNodes: [],
    headscaleUsers: [],
    headscaleEditingNode: null,
    headscaleConfigOpen: false,
    headscaleRegisterResult: null,
    headscalePolicy: null,
    headscalePolicyOpen: false,
    meshStatus: null,
    edgeNodes: [],
    dashboard: null,
    dashboardLoading: false,
    dashboardHistory: null,
    dashboardHistoryTarget: "hub",
    dashboardHistoryHours: 24,
    dashboardHistoryRequestID: 0,
    theme: "auto",
    themeEffective: "light",
    setupState: null,
    setupPreflight: null,
    setupPlan: null,
    setupResults: null,
    setupStep: 0,
    setupLoading: false,
    setupForm: {
      profile: "manual",
      adminAccess: "lan",
      meshPlan: "none",
      domain: "",
      acmeEmail: "",
      cloudflareApiToken: "",
      labSubnet: "",
      firewallMode: "local",
      allowedInterfaces: "",
      allowedNetworks: "",
      natInterface: "",
      headscaleApiUrl: "",
      headscaleLoginServer: "",
      headscaleApiKey: "",
    },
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
    loginLanguageSelect: document.querySelector("#loginLanguageSelect"),
    languageSelect: document.querySelector("#languageSelect"),
    loginThemeSelect: document.querySelector("#loginThemeSelect"),
    themeSelect: document.querySelector("#themeSelect"),
    userSummary: document.querySelector("#userSummary"),
    navOverview: document.querySelector("#navOverview"),
    overviewSection: document.querySelector("#overviewSection"),
    dashboardUpdated: document.querySelector("#dashboardUpdated"),
    dashboardRefreshButton: document.querySelector("#dashboardRefreshButton"),
    dashboardAlerts: document.querySelector("#dashboardAlerts"),
    dashboardStats: document.querySelector("#dashboardStats"),
    dashboardHubHostname: document.querySelector("#dashboardHubHostname"),
    dashboardHubBadge: document.querySelector("#dashboardHubBadge"),
    dashboardHubMeta: document.querySelector("#dashboardHubMeta"),
    dashboardHubResources: document.querySelector("#dashboardHubResources"),
    dashboardServices: document.querySelector("#dashboardServices"),
    dashboardNodes: document.querySelector("#dashboardNodes"),
    dashboardCertificates: document.querySelector("#dashboardCertificates"),
    dashboardEdgeNodesButton: document.querySelector("#dashboardEdgeNodesButton"),
    dashboardHistoryTarget: document.querySelector("#dashboardHistoryTarget"),
    dashboardHistoryRanges: document.querySelector("#dashboardHistoryRanges"),
    dashboardHistoryMeta: document.querySelector("#dashboardHistoryMeta"),
    dashboardHistoryChart: document.querySelector("#dashboardHistoryChart"),
    navHosts: document.querySelector("#navHosts"),
    navCertificates: document.querySelector("#navCertificates"),
    navAccessLists: document.querySelector("#navAccessLists"),
    navSettings: document.querySelector("#navSettings"),
    navWireGuard: document.querySelector("#navWireGuard"),
    navFirewall: document.querySelector("#navFirewall"),
    navWan: document.querySelector("#navWan"),
    navHeadscale: document.querySelector("#navHeadscale"),
    headscaleSection: document.querySelector("#headscaleSection"),
    hsConfigToggleButton: document.querySelector("#hsConfigToggleButton"),
    hsPolicyToggleButton: document.querySelector("#hsPolicyToggleButton"),
    hsPolicyPanel: document.querySelector("#hsPolicyPanel"),
    hsPolicyMeta: document.querySelector("#hsPolicyMeta"),
    hsGroupsList: document.querySelector("#hsGroupsList"),
    hsGroupForm: document.querySelector("#hsGroupForm"),
    hsGroupName: document.querySelector("#hsGroupName"),
    hsGroupMembers: document.querySelector("#hsGroupMembers"),
    hsGroupAdd: document.querySelector("#hsGroupAdd"),
    hsTagsList: document.querySelector("#hsTagsList"),
    hsTagForm: document.querySelector("#hsTagForm"),
    hsTagName: document.querySelector("#hsTagName"),
    hsTagMembers: document.querySelector("#hsTagMembers"),
    hsTagAdd: document.querySelector("#hsTagAdd"),
    hsRulesList: document.querySelector("#hsRulesList"),
    hsRuleForm: document.querySelector("#hsRuleForm"),
    hsRuleSrc: document.querySelector("#hsRuleSrc"),
    hsRuleDst: document.querySelector("#hsRuleDst"),
    hsRuleAdd: document.querySelector("#hsRuleAdd"),
    hsSubnetRuleForm: document.querySelector("#hsSubnetRuleForm"),
    hsSubnetRuleCidr: document.querySelector("#hsSubnetRuleCidr"),
    hsSubnetRuleSource: document.querySelector("#hsSubnetRuleSource"),
    hsSubnetRuleAdd: document.querySelector("#hsSubnetRuleAdd"),
    hsPolicyError: document.querySelector("#hsPolicyError"),
    hsRegisterButton: document.querySelector("#hsRegisterButton"),
    hsConfigPanel: document.querySelector("#hsConfigPanel"),
    hsConfigForm: document.querySelector("#hsConfigForm"),
    hsApiUrl: document.querySelector("#hsApiUrl"),
    hsLoginServer: document.querySelector("#hsLoginServer"),
    hsApiKey: document.querySelector("#hsApiKey"),
    hsApiKeyHint: document.querySelector("#hsApiKeyHint"),
    hsClearApiKey: document.querySelector("#hsClearApiKey"),
    hsConfigError: document.querySelector("#hsConfigError"),
    hsConfigSave: document.querySelector("#hsConfigSave"),
    hsDisconnected: document.querySelector("#hsDisconnected"),
    hsDisconnectedError: document.querySelector("#hsDisconnectedError"),
    hsContent: document.querySelector("#hsContent"),
    hsVersion: document.querySelector("#hsVersion"),
    hsApiUrlSummary: document.querySelector("#hsApiUrlSummary"),
    hsUserCount: document.querySelector("#hsUserCount"),
    hsNodeCount: document.querySelector("#hsNodeCount"),
    hsOnlineCount: document.querySelector("#hsOnlineCount"),
    hsLastSeen: document.querySelector("#hsLastSeen"),
    hsRefreshButton: document.querySelector("#hsRefreshButton"),
    hsUserForm: document.querySelector("#hsUserForm"),
    hsUserName: document.querySelector("#hsUserName"),
    hsUserAdd: document.querySelector("#hsUserAdd"),
    hsUsersList: document.querySelector("#hsUsersList"),
    hsNodesEmpty: document.querySelector("#hsNodesEmpty"),
    hsNodesBody: document.querySelector("#hsNodesBody"),
    hsNodeDialog: document.querySelector("#hsNodeDialog"),
    hsNodeDialogTitle: document.querySelector("#hsNodeDialogTitle"),
    hsNodeCloseIcon: document.querySelector("#hsNodeCloseIcon"),
    hsNodeId: document.querySelector("#hsNodeId"),
    hsNodeUser: document.querySelector("#hsNodeUser"),
    hsNodeAddresses: document.querySelector("#hsNodeAddresses"),
    hsNodeLastSeen: document.querySelector("#hsNodeLastSeen"),
    hsNodeKeys: document.querySelector("#hsNodeKeys"),
    hsNodeAvailableRoutes: document.querySelector("#hsNodeAvailableRoutes"),
    hsNodeApprovedRoutes: document.querySelector("#hsNodeApprovedRoutes"),
    hsNodeRenameForm: document.querySelector("#hsNodeRenameForm"),
    hsNodeName: document.querySelector("#hsNodeName"),
    hsNodeRenameButton: document.querySelector("#hsNodeRenameButton"),
    hsNodeRoutesForm: document.querySelector("#hsNodeRoutesForm"),
    hsNodeRoutes: document.querySelector("#hsNodeRoutes"),
    hsNodeRoutesSave: document.querySelector("#hsNodeRoutesSave"),
    hsNodeError: document.querySelector("#hsNodeError"),
    hsNodeDeleteButton: document.querySelector("#hsNodeDeleteButton"),
    hsNodeCloseButton: document.querySelector("#hsNodeCloseButton"),
    hsRegisterDialog: document.querySelector("#hsRegisterDialog"),
    hsRegisterCloseIcon: document.querySelector("#hsRegisterCloseIcon"),
    hsRegisterForm: document.querySelector("#hsRegisterForm"),
    hsRegisterUser: document.querySelector("#hsRegisterUser"),
    hsRegisterExpiration: document.querySelector("#hsRegisterExpiration"),
    hsRegisterReusable: document.querySelector("#hsRegisterReusable"),
    hsRegisterEphemeral: document.querySelector("#hsRegisterEphemeral"),
    hsRegisterRoutes: document.querySelector("#hsRegisterRoutes"),
    hsRegisterError: document.querySelector("#hsRegisterError"),
    hsRegisterCancel: document.querySelector("#hsRegisterCancel"),
    hsRegisterSubmit: document.querySelector("#hsRegisterSubmit"),
    hsRegisterResult: document.querySelector("#hsRegisterResult"),
    hsRegisterCommand: document.querySelector("#hsRegisterCommand"),
    hsRegisterKey: document.querySelector("#hsRegisterKey"),
    hsRegisterCopy: document.querySelector("#hsRegisterCopy"),
    hsRegisterDone: document.querySelector("#hsRegisterDone"),
    hsLabSubnet: document.querySelector("#hsLabSubnet"),
    hsAdvertiseButton: document.querySelector("#hsAdvertiseButton"),
    hsLocalStatus: document.querySelector("#hsLocalStatus"),
    hsModeRegisterButton: document.querySelector("#hsModeRegisterButton"),
    userVersion: document.querySelector("#userVersion"),
    pageTitle: document.querySelector("#pageTitle"),
    hostsSection: document.querySelector("#hostsSection"),
    certificatesSection: document.querySelector("#certificatesSection"),
    accessListsSection: document.querySelector("#accessListsSection"),
    settingsSection: document.querySelector("#settingsSection"),
    wireguardSection: document.querySelector("#wireguardSection"),
    firewallSection: document.querySelector("#firewallSection"),
    wanSection: document.querySelector("#wanSection"),
    wanUnavailable: document.querySelector("#wanUnavailable"),
    wanContent: document.querySelector("#wanContent"),
    wanState: document.querySelector("#wanState"),
    wanAddress: document.querySelector("#wanAddress"),
    wanUptime: document.querySelector("#wanUptime"),
    wanPasswordState: document.querySelector("#wanPasswordState"),
    wanUp: document.querySelector("#wanUp"),
    wanDown: document.querySelector("#wanDown"),
    wanForm: document.querySelector("#wanForm"),
    wanEnabled: document.querySelector("#wanEnabled"),
    wanEthernet: document.querySelector("#wanEthernet"),
    wanPPP: document.querySelector("#wanPPP"),
    wanUsername: document.querySelector("#wanUsername"),
    wanPassword: document.querySelector("#wanPassword"),
    wanMTU: document.querySelector("#wanMTU"),
    wanService: document.querySelector("#wanService"),
    wanDefaultRoute: document.querySelector("#wanDefaultRoute"),
    wanFormError: document.querySelector("#wanFormError"),
    wanSave: document.querySelector("#wanSave"),
    fwUnavailable: document.querySelector("#fwUnavailable"),
    fwContent: document.querySelector("#fwContent"),
    fwCurrentMode: document.querySelector("#fwCurrentMode"),
    fwAccessSummary: document.querySelector("#fwAccessSummary"),
    fwModeLocal: document.querySelector("#fwModeLocal"),
    fwModeVpn: document.querySelector("#fwModeVpn"),
    fwModePublic: document.querySelector("#fwModePublic"),
    fwPendingNotice: document.querySelector("#fwPendingNotice"),
    fwPendingDeadline: document.querySelector("#fwPendingDeadline"),
    fwConfirmSecure: document.querySelector("#fwConfirmSecure"),
    fwFormError: document.querySelector("#fwFormError"),
    fwKnockConfigured: document.querySelector("#fwKnockConfigured"),
    fwCloseSSH: document.querySelector("#fwCloseSSH"),
    fwAllowForm: document.querySelector("#fwAllowForm"),
    fwAllowNetworks: document.querySelector("#fwAllowNetworks"),
    fwAllowInterfaces: document.querySelector("#fwAllowInterfaces"),
    fwNATInterface: document.querySelector("#fwNATInterface"),
    fwAllowError: document.querySelector("#fwAllowError"),
    fwAllowSave: document.querySelector("#fwAllowSave"),
    wgUnavailable: document.querySelector("#wgUnavailable"),
    wgContent: document.querySelector("#wgContent"),
    wgServerForm: document.querySelector("#wgServerForm"),
    wgEnabled: document.querySelector("#wgEnabled"),
    wgInterfaceName: document.querySelector("#wgInterfaceName"),
    wgListenPort: document.querySelector("#wgListenPort"),
    wgSubnet: document.querySelector("#wgSubnet"),
    wgMTU: document.querySelector("#wgMTU"),
    wgDNS: document.querySelector("#wgDNS"),
    wgEndpoint: document.querySelector("#wgEndpoint"),
    wgAllowedNetworks: document.querySelector("#wgAllowedNetworks"),
    wgFormError: document.querySelector("#wgFormError"),
    wgSaveButton: document.querySelector("#wgSaveButton"),
    wgServerAddress: document.querySelector("#wgServerAddress"),
    wgServerPublicKey: document.querySelector("#wgServerPublicKey"),
    wgAddPeerButton: document.querySelector("#wgAddPeerButton"),
    wgPeersEmpty: document.querySelector("#wgPeersEmpty"),
    wgPeersBody: document.querySelector("#wgPeersBody"),
    wgPeerConfigDialog: document.querySelector("#wgPeerConfigDialog"),
    wgPeerConfigTitle: document.querySelector("#wgPeerConfigTitle"),
    wgPeerConfigQr: document.querySelector("#wgPeerConfigQr"),
    wgPeerConfigText: document.querySelector("#wgPeerConfigText"),
    wgPeerConfigDownload: document.querySelector("#wgPeerConfigDownload"),
    wgPeerConfigClose: document.querySelector("#wgPeerConfigClose"),
    settingsForm: document.querySelector("#settingsForm"),
    settingsAcmeEmail: document.querySelector("#settingsAcmeEmail"),
    settingsAcmeResolvers: document.querySelector("#settingsAcmeResolvers"),
    settingsAcmeStaging: document.querySelector("#settingsAcmeStaging"),
    settingsCloudflareToken: document.querySelector("#settingsCloudflareToken"),
    settingsTokenStatus: document.querySelector("#settingsTokenStatus"),
    settingsClearTokenWrapper: document.querySelector("#settingsClearTokenWrapper"),
    settingsClearCloudflareToken: document.querySelector("#settingsClearCloudflareToken"),
    settingsFormError: document.querySelector("#settingsFormError"),
    settingsSaveButton: document.querySelector("#settingsSaveButton"),
    settingsVersion: document.querySelector("#settingsVersion"),
    settingsDataDir: document.querySelector("#settingsDataDir"),
    settingsNginxManaged: document.querySelector("#settingsNginxManaged"),
    settingsNginxConfig: document.querySelector("#settingsNginxConfig"),
    settingsGeneratedConfig: document.querySelector("#settingsGeneratedConfig"),
    settingsUpstreamTLS: document.querySelector("#settingsUpstreamTLS"),
    settingsEdgeSshPublicKey: document.querySelector("#settingsEdgeSshPublicKey"),
    settingsEdgeSshInstallCommand: document.querySelector("#settingsEdgeSshInstallCommand"),
    settingsEdgeSshCopy: document.querySelector("#settingsEdgeSshCopy"),
    settingsEdgeSshRotate: document.querySelector("#settingsEdgeSshRotate"),
    settingsEdgeSshError: document.querySelector("#settingsEdgeSshError"),
    settingsSetupWizardButton: document.querySelector("#settingsSetupWizardButton"),
    setupWizardDialog: document.querySelector("#setupWizardDialog"),
    setupWizardTitle: document.querySelector("#setupWizardTitle"),
    setupWizardProgress: document.querySelector("#setupWizardProgress"),
    setupStepWelcome: document.querySelector("#setupStepWelcome"),
    setupStepPreflight: document.querySelector("#setupStepPreflight"),
    setupStepAccess: document.querySelector("#setupStepAccess"),
    setupStepMesh: document.querySelector("#setupStepMesh"),
    setupStepFirewall: document.querySelector("#setupStepFirewall"),
    setupStepReview: document.querySelector("#setupStepReview"),
    setupStepResults: document.querySelector("#setupStepResults"),
    setupProfile: document.querySelector("#setupProfile"),
    setupProfileHint: document.querySelector("#setupProfileHint"),
    setupAdminAccess: document.querySelector("#setupAdminAccess"),
    setupMeshPlan: document.querySelector("#setupMeshPlan"),
    setupPreflightRefresh: document.querySelector("#setupPreflightRefresh"),
    setupUseSuggested: document.querySelector("#setupUseSuggested"),
    setupPreflightSummary: document.querySelector("#setupPreflightSummary"),
    setupPreflightWarnings: document.querySelector("#setupPreflightWarnings"),
    setupDomain: document.querySelector("#setupDomain"),
    setupAcmeEmail: document.querySelector("#setupAcmeEmail"),
    setupCloudflareToken: document.querySelector("#setupCloudflareToken"),
    setupAccessNote: document.querySelector("#setupAccessNote"),
    setupLabSubnetWrapper: document.querySelector("#setupLabSubnetWrapper"),
    setupLabSubnet: document.querySelector("#setupLabSubnet"),
    setupHeadscaleFields: document.querySelector("#setupHeadscaleFields"),
    setupHeadscaleApiUrl: document.querySelector("#setupHeadscaleApiUrl"),
    setupHeadscaleLoginServer: document.querySelector("#setupHeadscaleLoginServer"),
    setupHeadscaleApiKey: document.querySelector("#setupHeadscaleApiKey"),
    setupHeadscaleKeyHint: document.querySelector("#setupHeadscaleKeyHint"),
    setupMeshNote: document.querySelector("#setupMeshNote"),
    setupFirewallMode: document.querySelector("#setupFirewallMode"),
    setupNatInterface: document.querySelector("#setupNatInterface"),
    setupAllowedInterfaces: document.querySelector("#setupAllowedInterfaces"),
    setupAllowedNetworks: document.querySelector("#setupAllowedNetworks"),
    setupReviewSummary: document.querySelector("#setupReviewSummary"),
    setupPlanWarnings: document.querySelector("#setupPlanWarnings"),
    setupPlanActions: document.querySelector("#setupPlanActions"),
    setupPlanError: document.querySelector("#setupPlanError"),
    setupResultList: document.querySelector("#setupResultList"),
    setupResultWarnings: document.querySelector("#setupResultWarnings"),
    setupPendingBox: document.querySelector("#setupPendingBox"),
    setupPendingDeadline: document.querySelector("#setupPendingDeadline"),
    setupConfirmFirewall: document.querySelector("#setupConfirmFirewall"),
    setupWizardError: document.querySelector("#setupWizardError"),
    setupSkipButton: document.querySelector("#setupSkipButton"),
    setupBackButton: document.querySelector("#setupBackButton"),
    setupNextButton: document.querySelector("#setupNextButton"),
    setupApplyButton: document.querySelector("#setupApplyButton"),
    setupFinishButton: document.querySelector("#setupFinishButton"),
    addAccessListButton: document.querySelector("#addAccessListButton"),
    addFirstAccessListButton: document.querySelector("#addFirstAccessListButton"),
    accessListsLoading: document.querySelector("#accessListsLoading"),
    accessListsEmpty: document.querySelector("#accessListsEmpty"),
    accessListsTableWrap: document.querySelector("#accessListsTableWrap"),
    accessListsBody: document.querySelector("#accessListsBody"),
    accessListDialog: document.querySelector("#accessListDialog"),
    accessListForm: document.querySelector("#accessListForm"),
    accessListDialogTitle: document.querySelector("#accessListDialogTitle"),
    closeAccessListDialogButton: document.querySelector("#closeAccessListDialogButton"),
    cancelAccessListButton: document.querySelector("#cancelAccessListButton"),
    accessListFormError: document.querySelector("#accessListFormError"),
    saveAccessListButton: document.querySelector("#saveAccessListButton"),
    accessListName: document.querySelector("#accessListName"),
    accessListSatisfyAny: document.querySelector("#accessListSatisfyAny"),
    accessListPassAuth: document.querySelector("#accessListPassAuth"),
    addAccessListClientButton: document.querySelector("#addAccessListClientButton"),
    accessListClientsList: document.querySelector("#accessListClientsList"),
    addAccessListUserButton: document.querySelector("#addAccessListUserButton"),
    accessListUsersList: document.querySelector("#accessListUsersList"),
    hostAccessList: document.querySelector("#hostAccessList"),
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
    addCustomCertificateButton: document.querySelector("#addCustomCertificateButton"),
    customCertDialog: document.querySelector("#customCertDialog"),
    customCertForm: document.querySelector("#customCertForm"),
    closeCustomCertDialogButton: document.querySelector("#closeCustomCertDialogButton"),
    cancelCustomCertButton: document.querySelector("#cancelCustomCertButton"),
    customCertName: document.querySelector("#customCertName"),
    customCertFile: document.querySelector("#customCertFile"),
    customCertPEM: document.querySelector("#customCertPEM"),
    customCertKeyFile: document.querySelector("#customCertKeyFile"),
    customCertKey: document.querySelector("#customCertKey"),
    customCertFormError: document.querySelector("#customCertFormError"),
    saveCustomCertButton: document.querySelector("#saveCustomCertButton"),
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
    hostNode: document.querySelector("#hostNode"),
    edgeNodesButton: document.querySelector("#edgeNodesButton"),
    edgeNodesDialog: document.querySelector("#edgeNodesDialog"),
    closeEdgeNodesDialogButton: document.querySelector("#closeEdgeNodesDialogButton"),
    edgeProvForm: document.querySelector("#edgeProvForm"),
    edgeProvName: document.querySelector("#edgeProvName"),
    edgeProvHost: document.querySelector("#edgeProvHost"),
    edgeProvPort: document.querySelector("#edgeProvPort"),
    edgeProvUser: document.querySelector("#edgeProvUser"),
    edgeProvHeadscaleUser: document.querySelector("#edgeProvHeadscaleUser"),
    edgeProvPassword: document.querySelector("#edgeProvPassword"),
    edgeProvFingerprint: document.querySelector("#edgeProvFingerprint"),
    edgeProvAcceptKey: document.querySelector("#edgeProvAcceptKey"),
    edgeProvTest: document.querySelector("#edgeProvTest"),
    edgeProvSubmit: document.querySelector("#edgeProvSubmit"),
    edgeProvStatus: document.querySelector("#edgeProvStatus"),
    edgeProvError: document.querySelector("#edgeProvError"),
    edgeNodeForm: document.querySelector("#edgeNodeForm"),
    edgeNodeName: document.querySelector("#edgeNodeName"),
    edgeNodeURL: document.querySelector("#edgeNodeURL"),
    edgeNodeAdd: document.querySelector("#edgeNodeAdd"),
    edgeNodeError: document.querySelector("#edgeNodeError"),
    edgeNodeTokenPanel: document.querySelector("#edgeNodeTokenPanel"),
    edgeNodeToken: document.querySelector("#edgeNodeToken"),
    edgeNodeTokenCopy: document.querySelector("#edgeNodeTokenCopy"),
    edgeNodeKeyPanel: document.querySelector("#edgeNodeKeyPanel"),
    edgeNodePublicKey: document.querySelector("#edgeNodePublicKey"),
    edgeNodeInstallCommand: document.querySelector("#edgeNodeInstallCommand"),
    edgeNodeKeyCopy: document.querySelector("#edgeNodeKeyCopy"),
    edgeNodesList: document.querySelector("#edgeNodesList"),
    edgeDeployDialog: document.querySelector("#edgeDeployDialog"),
    edgeDeployForm: document.querySelector("#edgeDeployForm"),
    edgeDeployTitle: document.querySelector("#edgeDeployTitle"),
    closeEdgeDeployDialogButton: document.querySelector("#closeEdgeDeployDialogButton"),
    cancelEdgeDeployButton: document.querySelector("#cancelEdgeDeployButton"),
    edgeDeployHost: document.querySelector("#edgeDeployHost"),
    edgeDeployPort: document.querySelector("#edgeDeployPort"),
    edgeDeployUser: document.querySelector("#edgeDeployUser"),
    edgeDeployPassword: document.querySelector("#edgeDeployPassword"),
    edgeDeployPrivateKey: document.querySelector("#edgeDeployPrivateKey"),
    edgeDeployFingerprint: document.querySelector("#edgeDeployFingerprint"),
    edgeDeployAcceptKey: document.querySelector("#edgeDeployAcceptKey"),
    edgeDeployError: document.querySelector("#edgeDeployError"),
    submitEdgeDeployButton: document.querySelector("#submitEdgeDeployButton"),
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

  function t(key, params = {}) {
    let template = state.messages[key];
    if (template === undefined || template === null || template === "") {
      template = state.fallbackMessages[key];
    }
    if (template === undefined || template === null) {
      template = key;
    }
    return String(template).replace(/\{(\w+)\}/g, (match, name) => (
      Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : match
    ));
  }

  function readStoredLocale() {
    try {
      return window.localStorage.getItem("npm_go_locale") || "";
    } catch (_) {
      return "";
    }
  }

  function storeLocale(code) {
    try {
      window.localStorage.setItem("npm_go_locale", code);
    } catch (_) {
      // Persisting the preference is best-effort.
    }
  }

  function populateThemeSelectors() {
    const labels = {
      auto: t("theme.auto") === "theme.auto" ? "Auto" : t("theme.auto"),
      light: t("theme.light") === "theme.light" ? "Light" : t("theme.light"),
      dark: t("theme.dark") === "theme.dark" ? "Dark" : t("theme.dark"),
    };
    for (const select of [elements.loginThemeSelect, elements.themeSelect]) {
      if (!select) continue;
      select.replaceChildren();
      for (const value of ["auto", "light", "dark"]) {
        const option = document.createElement("option");
        option.value = value;
        option.textContent = labels[value];
        select.appendChild(option);
      }
      select.value = state.theme;
    }
  }

  function initTheme() {
    const helper = window.quietgatewayTheme;
    if (helper && typeof helper.apply === "function") {
      helper.apply();
      state.theme = helper.read();
      state.themeEffective = document.documentElement.getAttribute("data-theme") || "light";
    } else {
      let stored = "auto";
      try {
        stored = window.localStorage.getItem("quietgateway_theme") || "auto";
      } catch (_) {
        // ignore storage errors
      }
      state.theme = ["auto", "light", "dark"].includes(stored) ? stored : "auto";
      const systemDark = Boolean(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
      state.themeEffective = state.theme === "auto" ? (systemDark ? "dark" : "light") : state.theme;
      document.documentElement.setAttribute("data-theme", state.themeEffective);
      document.documentElement.setAttribute("data-theme-pref", state.theme);
    }
    populateThemeSelectors();
  }

  function applyThemePreference(preference) {
    const next = ["auto", "light", "dark"].includes(preference) ? preference : "auto";
    const helper = window.quietgatewayTheme;
    if (helper && typeof helper.set === "function") {
      helper.set(next);
      state.theme = helper.read();
      state.themeEffective = document.documentElement.getAttribute("data-theme") || "light";
    } else {
      state.theme = next;
      try {
        window.localStorage.setItem("quietgateway_theme", next);
      } catch (_) {
        // Best-effort persistence.
      }
      const systemDark = Boolean(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
      state.themeEffective = next === "auto" ? (systemDark ? "dark" : "light") : next;
      document.documentElement.setAttribute("data-theme", state.themeEffective);
      document.documentElement.setAttribute("data-theme-pref", next);
    }
    populateThemeSelectors();
  }

  async function fetchLocaleMessages(entry) {
    if (state.localeCache[entry.code]) {
      return state.localeCache[entry.code];
    }
    const response = await fetch(entry.file, { cache: "no-store" });
    if (!response.ok) {
      throw new Error(`Locale could not be loaded: ${entry.code}`);
    }
    const document = await response.json();
    const cached = {
      messages: document.messages || {},
      meta: document.meta || {},
    };
    state.localeCache[entry.code] = cached;
    return cached;
  }

  async function loadLocale(code) {
    const entry = state.locales.find((item) => item.code === code);
    if (!entry) {
      throw new Error(`Unsupported locale: ${code}`);
    }
    const document = await fetchLocaleMessages(entry);
    state.locale = entry.code;
    state.localeMeta = {
      code: entry.code,
      name: entry.name || entry.code,
      dir: entry.dir || document.meta.dir || "ltr",
    };
    state.messages = document.messages;

    const fallbackCode = entry.code === "tr" ? "en" : "tr";
    const fallbackEntry = state.locales.find((item) => item.code === fallbackCode && item.code !== entry.code)
      || state.locales.find((item) => item.code !== entry.code);
    if (fallbackEntry) {
      try {
        const fallback = await fetchLocaleMessages(fallbackEntry);
        state.fallbackMessages = fallback.messages || {};
      } catch (_) {
        state.fallbackMessages = {};
      }
    } else {
      state.fallbackMessages = {};
    }
  }

  function populateLanguageSelectors() {
    for (const select of [elements.loginLanguageSelect, elements.languageSelect]) {
      if (!select) continue;
      select.replaceChildren();
      for (const locale of state.locales) {
        const option = document.createElement("option");
        option.value = locale.code;
        option.textContent = locale.name;
        select.append(option);
      }
      select.value = state.locale;
    }
  }

  function applyStaticTranslations() {
    document.documentElement.lang = state.localeMeta.code || state.locale;
    document.documentElement.dir = state.localeMeta.dir || "ltr";
    document.title = t("app.title");
    for (const element of document.querySelectorAll("[data-i18n]")) {
      element.textContent = t(element.getAttribute("data-i18n"));
    }
    for (const element of document.querySelectorAll("[data-i18n-html]")) {
      element.innerHTML = t(element.getAttribute("data-i18n-html"));
    }
    for (const element of document.querySelectorAll("[data-i18n-placeholder]")) {
      element.setAttribute("placeholder", t(element.getAttribute("data-i18n-placeholder")));
    }
    for (const element of document.querySelectorAll("[data-i18n-title]")) {
      element.setAttribute("title", t(element.getAttribute("data-i18n-title")));
    }
    for (const element of document.querySelectorAll("[data-i18n-aria-label]")) {
      element.setAttribute("aria-label", t(element.getAttribute("data-i18n-aria-label")));
    }
    if (elements.loginLanguageSelect) elements.loginLanguageSelect.value = state.locale;
    if (elements.languageSelect) elements.languageSelect.value = state.locale;
    populateThemeSelectors();
  }

  function refreshDynamicLanguage() {
    if (elements.passwordDialog.open) {
      elements.passwordDialogTitle.textContent = t(state.passwordChangeRequired ? "password.requiredTitle" : "password.title");
    }
    if (elements.certDialog.open) {
      elements.certDialogTitle.textContent = t("certDialog.title");
    }
    if (elements.accessListDialog.open) {
      elements.accessListDialogTitle.textContent = t(state.editingAccessListID !== null ? "accessListDialog.editTitle" : "accessListDialog.newTitle");
    }
    if (elements.hostDialog.open) {
      elements.hostDialogTitle.textContent = t(state.editingHostID !== null ? "hostDialog.editTitle" : "hostDialog.newTitle");
      const selectedCertificate = elements.hostCertificate.value;
      const selectedAccessList = elements.hostAccessList.value;
      const forceSSL = elements.forceSSL.checked;
      populateHostCertificateOptions(Number(selectedCertificate) || 0);
      populateHostAccessListOptions(Number(selectedAccessList) || 0);
      elements.forceSSL.checked = forceSSL;
      syncForceSSL();
    }
    if (elements.dashboardView.hidden) {
      showSection("overview");
      return;
    }
    showSection(state.activeSection);
    if (state.dashboard) renderDashboard();
    renderHosts();
    renderCertificates();
    renderAccessLists();
    renderEdgeNodes();
    if (state.headscaleStatus) renderHeadscale();
    if (state.settings) {
      renderSettingsTokenUI();
      renderSettingsSystem();
    }
    if (state.importPreview) {
      renderImportPreview();
    }
    if (elements.setupWizardDialog.open) {
      readSetupForm();
      populateSetupSelects();
      writeSetupForm();
      renderSetupWizard();
    }
    loadNginxStatus();
  }

  async function initI18n() {
    let locales = [];
    try {
      const response = await fetch("/locales/index.json", { cache: "no-store" });
      if (response.ok) {
        const payload = await response.json();
        if (Array.isArray(payload.locales)) locales = payload.locales;
      }
    } catch (_) {
      // The fallback Turkish palette still allows the UI to work.
    }
    if (locales.length === 0) {
      locales = [{ code: "tr", name: "Türkçe", dir: "ltr", file: "/locales/tr.json" }];
    }
    state.locales = locales.filter((locale) => locale && locale.code && locale.file);
    if (state.locales.length === 0) {
      state.locales = [{ code: "tr", name: "Türkçe", dir: "ltr", file: "/locales/tr.json" }];
    }

    const stored = readStoredLocale();
    const browserCode = String(navigator.language || "tr").toLowerCase().split("-")[0];
    const chosen = state.locales.find((locale) => locale.code === stored)
      || state.locales.find((locale) => locale.code === browserCode)
      || state.locales.find((locale) => locale.code === "tr")
      || state.locales[0];
    try {
      await loadLocale(chosen.code);
    } catch (_) {
      const fallback = state.locales.find((locale) => locale.code === "tr") || state.locales[0];
      try {
        await loadLocale(fallback.code);
      } catch (_) {
        state.messages = {};
        state.fallbackMessages = {};
      }
    }
    populateLanguageSelectors();
    applyStaticTranslations();
  }

  async function changeLanguage(code) {
    try {
      storeLocale(code);
      await loadLocale(code);
      applyStaticTranslations();
      refreshDynamicLanguage();
    } catch (error) {
      showToast(error.message || "Language could not be loaded.", "error");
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
      throw new APIError(t("errors.network"), 0, "network_error");
    }

    const contentType = response.headers.get("content-type") || "";
    const payload = contentType.includes("application/json")
      ? await response.json().catch(() => ({}))
      : {};

    if (!response.ok) {
      const error = payload.error || {};
      if (response.status === 401 && path !== "/api/auth/login") {
        // An in-memory user with a failing authenticated request means the
        // browser dropped or never stored the session cookie (shields,
        // cookie-blocking extension, or site data settings).
        const cookieProblem = Boolean(state.user) && path !== "/api/auth/me";
        if (cookieProblem) {
          showToast(t("errors.cookieStorage"), "error");
        }
        showLogin();
      }
      if (error.code === "password_change_required") {
        state.passwordChangeRequired = true;
        openPasswordDialog(true);
      }
      const code = error.code || "request_failed";
      const translationKey = `errors.${code}`;
      let message = error.message || t("errors.requestFailed", { status: response.status });
      if (Object.prototype.hasOwnProperty.call(state.messages, translationKey)
        || Object.prototype.hasOwnProperty.call(state.fallbackMessages, translationKey)) {
        message = t(translationKey, { detail: error.message || "" });
      }
      throw new APIError(message, response.status, code);
    }
    return payload;
  }

  function showLogin() {
    state.user = null;
    state.hosts = [];
    state.certificates = [];
    state.accessLists = [];
    state.settings = null;
    state.system = null;
    state.acmeConfigured = false;
    state.wireGuardConfig = null;
    state.wireGuardPeers = [];
    state.wireGuardSupported = false;
    state.headscaleStatus = null;
    state.headscaleOverview = null;
    state.headscaleNodes = [];
    state.headscaleUsers = [];
    state.headscaleEditingNode = null;
    state.headscaleConfigOpen = false;
    state.headscaleRegisterResult = null;
    state.headscalePolicy = null;
    state.headscalePolicyOpen = false;
    state.meshStatus = null;
    state.edgeNodes = [];
    state.dashboard = null;
    state.dashboardLoading = false;
    state.dashboardHistory = null;
    state.dashboardHistoryTarget = "hub";
    state.dashboardHistoryHours = 24;
    state.dashboardHistoryRequestID = 0;
    state.setupState = null;
    state.setupPreflight = null;
    state.setupPlan = null;
    state.setupResults = null;
    state.setupStep = 0;
    state.setupLoading = false;
    state.edgeDeployNode = null;
    state.activeSection = "overview";
    state.passwordChangeRequired = false;
    elements.dashboardView.hidden = true;
    elements.loginView.hidden = false;
    elements.loginPassword.value = "";
    if (elements.hostDialog.open) elements.hostDialog.close();
    if (elements.certDialog.open) elements.certDialog.close();
    if (elements.importDialog.open) elements.importDialog.close();
    if (elements.accessListDialog.open) elements.accessListDialog.close();
    if (elements.passwordDialog.open) elements.passwordDialog.close();
    if (elements.hsNodeDialog.open) elements.hsNodeDialog.close();
    if (elements.hsRegisterDialog.open) elements.hsRegisterDialog.close();
    if (elements.edgeNodesDialog.open) elements.edgeNodesDialog.close();
    if (elements.customCertDialog.open) elements.customCertDialog.close();
    if (elements.edgeDeployDialog.open) elements.edgeDeployDialog.close();
    if (elements.setupWizardDialog.open) elements.setupWizardDialog.close();
    resetImportDialog();
    resetAccessListDialog();
    elements.passwordForm.reset();
    elements.certForm.reset();
    elements.customCertForm.reset();
    setPasswordError("");
    setCertError("");
    window.setTimeout(() => elements.loginEmail.focus(), 0);
  }

  function showSection(section) {
    const available = ["overview", "hosts", "certificates", "accessLists", "wireguard", "firewall", "wan", "headscale", "settings"];
    state.activeSection = available.includes(section) ? section : "overview";
    const showing = state.activeSection;
    elements.overviewSection.hidden = showing !== "overview";
    elements.hostsSection.hidden = showing !== "hosts";
    elements.certificatesSection.hidden = showing !== "certificates";
    elements.accessListsSection.hidden = showing !== "accessLists";
    elements.wireguardSection.hidden = showing !== "wireguard";
    elements.firewallSection.hidden = showing !== "firewall";
    elements.wanSection.hidden = showing !== "wan";
    elements.headscaleSection.hidden = showing !== "headscale";
    elements.settingsSection.hidden = showing !== "settings";
    elements.navOverview.classList.toggle("nav__item--active", showing === "overview");
    elements.navHosts.classList.toggle("nav__item--active", showing === "hosts");
    elements.navCertificates.classList.toggle("nav__item--active", showing === "certificates");
    elements.navAccessLists.classList.toggle("nav__item--active", showing === "accessLists");
    elements.navWireGuard.classList.toggle("nav__item--active", showing === "wireguard");
    elements.navFirewall.classList.toggle("nav__item--active", showing === "firewall");
    elements.navWan.classList.toggle("nav__item--active", showing === "wan");
    elements.navHeadscale.classList.toggle("nav__item--active", showing === "headscale");
    elements.navSettings.classList.toggle("nav__item--active", showing === "settings");
    const titles = {
      overview: "topbar.pageOverview",
      hosts: "topbar.pageHosts",
      certificates: "topbar.pageCertificates",
      accessLists: "topbar.pageAccessLists",
      wireguard: "topbar.pageWireGuard",
      firewall: "topbar.pageFirewall",
      wan: "topbar.pageWan",
      headscale: "topbar.pageHeadscale",
      settings: "topbar.pageSettings",
    };
    elements.pageTitle.textContent = t(titles[showing] || "topbar.pageOverview");
    if (showing === "overview" && state.dashboard) renderDashboard();
  }

  function showDashboard() {
    elements.loginView.hidden = true;
    elements.dashboardView.hidden = false;
    elements.userSummary.textContent = state.user?.email || "";
    const uiVersion = document.querySelector('meta[name="ui-version"]')?.content || "";
    elements.userVersion.textContent = uiVersion ? `UI: ${uiVersion}` : "";
    showSection("overview");
  }

  async function loadAll() {
    await Promise.all([loadDashboard(), loadHosts(), loadCertificates(), loadAccessLists(), loadSettings(), loadNginxStatus(), loadWireGuard(), loadFirewall(), loadWan(), loadHeadscale(), loadEdgeNodes(), loadSetupState()]);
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
    elements.previewImportButton.textContent = t("import.preview");
    elements.commitImportButton.disabled = false;
    elements.commitImportButton.textContent = t("import.commit");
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
      ? t("password.requiredTitle")
      : t("password.title");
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
      setPasswordError(t("password.errorShort"));
      return;
    }
    if (newPassword !== confirmation) {
      setPasswordError(t("password.errorMismatch"));
      return;
    }
    if (newPassword === currentPassword) {
      setPasswordError(t("password.errorSame"));
      return;
    }

    elements.savePasswordButton.disabled = true;
    elements.savePasswordButton.textContent = t("password.saving");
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
      maybeOpenSetupWizard();
      showToast(t("password.changed"), "success");
    } catch (error) {
      setPasswordError(error.message);
    } finally {
      elements.savePasswordButton.disabled = false;
      elements.savePasswordButton.textContent = t("password.save");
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
    elements.loginButton.textContent = t("login.submitting");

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
      maybeOpenSetupWizard();
    } catch (error) {
      setLoginError(error.message);
    } finally {
      elements.loginButton.disabled = false;
      elements.loginButton.textContent = t("login.submit");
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
    elements.importSelectionCount.textContent = t("import.selectionCount", { selected, total: boxes.length });
    elements.commitImportButton.disabled = selected === 0;
    elements.commitImportButton.textContent = `${t("import.commit")} (${selected})`;
    elements.importSelectAll.disabled = boxes.length === 0;
    elements.importSelectAll.checked = boxes.length > 0 && selected === boxes.length;
    elements.importSelectAll.indeterminate = selected > 0 && selected < boxes.length;
  }

  function renderImportPreview() {
    const report = state.importPreview || {};
    const hosts = Array.isArray(report.hosts) ? report.hosts : [];
    elements.importSummary.replaceChildren();
    const summaryItems = [
      t("import.summaryActive", { count: report.hostsScanned ?? hosts.length }),
      t("import.summarySelectable", { count: hosts.filter((host) => host.importable).length }),
      t("import.summaryReadyCerts", { count: report.certificatesImported ?? 0 }),
      t("import.summaryPendingCerts", { count: report.certificatesPending ?? 0 }),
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
      checkbox.setAttribute("aria-label", t("import.importAria", { name: host.name }));
      checkbox.addEventListener("change", updateImportSelection);
      selectCell.append(checkbox);

      const hostCell = document.createElement("td");
      const hostName = document.createElement("span");
      hostName.className = "cell-title";
      hostName.textContent = host.name;
      const hostMeta = document.createElement("span");
      hostMeta.className = "cell-subtitle";
      hostMeta.textContent = `#${host.id}${host.enabled ? "" : t("import.inactiveSuffix")}`;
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
      forwardMeta.textContent = host.webSocketEnabled ? t("import.websocketEnabled") : "";
      forwardCell.append(forward, forwardMeta);

      const sslCell = document.createElement("td");
      if (host.certificateAvailable) {
        const ssl = document.createElement("span");
        ssl.className = "status status--success";
        ssl.textContent = host.certificateName || t("import.certName", { id: host.certificateId });
        sslCell.append(ssl);
        if (host.forceSSL) {
          const redirect = document.createElement("span");
          redirect.className = "cell-subtitle";
          redirect.textContent = t("import.redirect");
          sslCell.append(redirect);
        }
      } else if (host.certificateId) {
        const ssl = document.createElement("span");
        ssl.className = "status status--warning";
        ssl.textContent = t("import.certName", { id: host.certificateId });
        const sslMeta = document.createElement("span");
        sslMeta.className = "cell-subtitle";
        sslMeta.textContent = t("import.certNotReady");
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
        status.textContent = t("import.statusSkipped");
        statusCell.append(status);
        if (host.reason) {
          const reason = document.createElement("div");
          reason.className = "import-warning";
          reason.textContent = host.reason;
          statusCell.append(reason);
        }
      } else if (host.warnings && host.warnings.length > 0) {
        status.className = "status status--warning";
        status.textContent = t("import.statusWarning");
        statusCell.append(status);
        const warning = document.createElement("div");
        warning.className = "import-warning";
        warning.textContent = host.warnings.join("\n");
        statusCell.append(warning);
      } else {
        status.className = "status status--success";
        status.textContent = t("import.statusReady");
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
      setImportError(t("import.selectFileError"));
      return;
    }
    state.importFile = file;
    const formData = new FormData();
    formData.append("file", file, file.name);

    elements.previewImportButton.disabled = true;
    elements.previewImportButton.textContent = t("import.previewLoading");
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
      elements.previewImportButton.textContent = t("import.preview");
    }
  }

  async function commitNPMImport() {
    setImportError("");
    const selected = Array.from(elements.importCandidatesBody.querySelectorAll(".import-checkbox:not(:disabled):checked"))
      .map((checkbox) => Number(checkbox.dataset.hostId))
      .filter((id) => Number.isInteger(id) && id > 0);
    if (selected.length === 0) {
      setImportError(t("import.selectHostError"));
      return;
    }
    const file = state.importFile || elements.importFile.files[0];
    if (!file) {
      setImportError(t("import.fileMissingError"));
      return;
    }
    const formData = new FormData();
    formData.append("file", file, file.name);
    formData.append("hostIds", JSON.stringify(selected));

    elements.commitImportButton.disabled = true;
    elements.commitImportButton.textContent = t("import.committing");
    try {
      const result = await api("/api/import-npm/commit", {
        method: "POST",
        body: formData,
      });
      const report = result.report || {};
      closeImportDialog();
      await loadAll();
      const summary = t("import.completed", {
        hosts: report.hostsImported || 0,
        readyCerts: report.certificatesImported || 0,
        pendingCerts: report.certificatesPending || 0,
      });
      showToast(result.warning ? `${summary} ${result.warning}` : summary, result.warning ? "error" : "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setImportError(error.message);
      elements.commitImportButton.disabled = false;
      elements.commitImportButton.textContent = `${t("import.commit")} (${selected.length})`;
    }
  }

  function setAccessListError(message) {
    elements.accessListFormError.textContent = message || "";
    elements.accessListFormError.hidden = !message;
  }

  function addAccessListClientRow(client = { directive: "allow", address: "" }) {
    const row = document.createElement("div");
    row.className = "access-rule-row";

    const directiveSelect = document.createElement("select");
    directiveSelect.setAttribute("aria-label", t("accessListDialog.directive"));
    for (const directive of ["allow", "deny"]) {
      const option = document.createElement("option");
      option.value = directive;
      option.textContent = t(directive === "allow" ? "accessListDialog.allow" : "accessListDialog.deny");
      directiveSelect.append(option);
    }
    directiveSelect.value = client.directive === "deny" ? "deny" : "allow";

    const addressInput = document.createElement("input");
    addressInput.type = "text";
    addressInput.maxLength = 128;
    addressInput.placeholder = t("accessListDialog.addressPlaceholder");
    addressInput.setAttribute("aria-label", t("accessListDialog.address"));
    addressInput.value = client.address || "";

    const removeButton = document.createElement("button");
    removeButton.type = "button";
    removeButton.className = "icon-button icon-button--danger";
    removeButton.title = t("accessListDialog.remove");
    removeButton.setAttribute("aria-label", t("accessListDialog.remove"));
    removeButton.textContent = "×";
    removeButton.addEventListener("click", () => row.remove());

    row.append(directiveSelect, addressInput, removeButton);
    elements.accessListClientsList.append(row);
  }

  function collectAccessListClients() {
    return Array.from(elements.accessListClientsList.querySelectorAll(".access-rule-row"))
      .map((row) => ({
        directive: row.querySelector("select").value,
        address: row.querySelector("input").value.trim(),
      }))
      .filter((client) => client.address !== "");
  }

  function addAccessListUserRow(user = { username: "", password: "" }) {
    const row = document.createElement("div");
    row.className = "access-user-row";

    const usernameInput = document.createElement("input");
    usernameInput.type = "text";
    usernameInput.maxLength = 64;
    usernameInput.placeholder = t("accessListDialog.username");
    usernameInput.setAttribute("aria-label", t("accessListDialog.username"));
    usernameInput.value = user.username || "";

    const passwordInput = document.createElement("input");
    passwordInput.type = "password";
    passwordInput.maxLength = 128;
    passwordInput.autocomplete = "new-password";
    passwordInput.placeholder = t(state.editingAccessListID !== null ? "accessListDialog.passwordKeep" : "accessListDialog.password");
    passwordInput.setAttribute("aria-label", t("accessListDialog.password"));
    passwordInput.value = user.password || "";

    const removeButton = document.createElement("button");
    removeButton.type = "button";
    removeButton.className = "icon-button icon-button--danger";
    removeButton.title = t("accessListDialog.remove");
    removeButton.setAttribute("aria-label", t("accessListDialog.remove"));
    removeButton.textContent = "×";
    removeButton.addEventListener("click", () => row.remove());

    row.append(usernameInput, passwordInput, removeButton);
    elements.accessListUsersList.append(row);
  }

  function collectAccessListUsers() {
    return Array.from(elements.accessListUsersList.querySelectorAll(".access-user-row"))
      .map((row) => {
        const inputs = row.querySelectorAll("input");
        return { username: inputs[0].value.trim(), password: inputs[1].value };
      })
      .filter((user) => user.username || user.password);
  }

  function resetAccessListDialog() {
    state.editingAccessListID = null;
    elements.accessListForm.reset();
    elements.accessListClientsList.replaceChildren();
    elements.accessListUsersList.replaceChildren();
    setAccessListError("");
    elements.saveAccessListButton.disabled = false;
    elements.saveAccessListButton.textContent = t("accessListDialog.save");
  }

  function openAccessListDialog(list = null) {
    resetAccessListDialog();
    state.editingAccessListID = list?.id || null;
    elements.accessListDialogTitle.textContent = t(list ? "accessListDialog.editTitle" : "accessListDialog.newTitle");
    if (list) {
      elements.accessListName.value = list.name || "";
      elements.accessListSatisfyAny.checked = Boolean(list.satisfyAny);
      elements.accessListPassAuth.checked = Boolean(list.passAuth);
      for (const client of list.clients || []) addAccessListClientRow(client);
      for (const user of list.users || []) addAccessListUserRow({ username: user.username, password: "" });
    }
    elements.accessListDialog.showModal();
    window.setTimeout(() => elements.accessListName.focus(), 0);
  }

  function closeAccessListDialog() {
    if (elements.accessListDialog.open) elements.accessListDialog.close();
    resetAccessListDialog();
  }

  async function loadAccessLists() {
    elements.accessListsLoading.hidden = false;
    elements.accessListsEmpty.hidden = true;
    elements.accessListsTableWrap.hidden = true;

    try {
      const payload = await api("/api/access-lists");
      state.accessLists = Array.isArray(payload.items) ? payload.items : [];
      renderAccessLists();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
      elements.accessListsLoading.hidden = true;
    }
  }

  function renderAccessLists() {
    elements.accessListsBody.replaceChildren();
    elements.accessListsLoading.hidden = true;
    elements.accessListsEmpty.hidden = state.accessLists.length !== 0;
    elements.accessListsTableWrap.hidden = state.accessLists.length === 0;

    for (const list of state.accessLists) {
      elements.accessListsBody.append(createAccessListRow(list));
    }
  }

  function createAccessListRow(list) {
    const row = document.createElement("tr");

    const nameCell = document.createElement("td");
    const name = document.createElement("span");
    name.className = "cell-title";
    name.textContent = list.name;
    const idLabel = document.createElement("span");
    idLabel.className = "cell-subtitle";
    idLabel.textContent = `#${list.id}`;
    nameCell.append(name, idLabel);

    const usersCell = document.createElement("td");
    if (list.users && list.users.length > 0) {
      const userList = document.createElement("div");
      userList.className = "domain-list";
      for (const user of list.users) {
        const chip = document.createElement("span");
        chip.className = "domain-chip";
        chip.textContent = user.username;
        userList.append(chip);
      }
      usersCell.append(userList);
    } else {
      const none = document.createElement("span");
      none.className = "muted";
      none.textContent = t("accessLists.none");
      usersCell.append(none);
    }

    const clientsCell = document.createElement("td");
    if (list.clients && list.clients.length > 0) {
      const ruleList = document.createElement("div");
      ruleList.className = "rule-list";
      for (const client of list.clients) {
        const chip = document.createElement("span");
        chip.className = `rule-chip rule-chip--${client.directive === "deny" ? "deny" : "allow"}`;
        chip.textContent = `${client.directive} ${client.address}`;
        ruleList.append(chip);
      }
      clientsCell.append(ruleList);
    } else {
      const none = document.createElement("span");
      none.className = "muted";
      none.textContent = t("accessLists.none");
      clientsCell.append(none);
    }

    const modeCell = document.createElement("td");
    const modeList = document.createElement("div");
    modeList.className = "domain-list";
    const satisfyChip = document.createElement("span");
    satisfyChip.className = "domain-chip";
    satisfyChip.textContent = t(list.satisfyAny ? "accessLists.modeAny" : "accessLists.modeAll");
    modeList.append(satisfyChip);
    if (list.passAuth) {
      const passChip = document.createElement("span");
      passChip.className = "domain-chip";
      passChip.textContent = t("accessLists.modePassAuth");
      modeList.append(passChip);
    }
    modeCell.append(modeList);

    const actionsCell = document.createElement("td");
    const actions = document.createElement("div");
    actions.className = "row-actions";
    const editButton = document.createElement("button");
    editButton.type = "button";
    editButton.className = "icon-button";
    editButton.title = t("hosts.editTitle");
    editButton.setAttribute("aria-label", t("accessLists.editAria", { name: list.name }));
    editButton.textContent = "✎";
    editButton.addEventListener("click", () => openAccessListDialog(list));
    const deleteButton = document.createElement("button");
    deleteButton.type = "button";
    deleteButton.className = "icon-button icon-button--danger";
    deleteButton.title = t("hosts.deleteTitle");
    deleteButton.setAttribute("aria-label", t("accessLists.deleteAria", { name: list.name }));
    deleteButton.textContent = "×";
    deleteButton.addEventListener("click", () => deleteAccessList(list));
    actions.append(editButton, deleteButton);
    actionsCell.append(actions);

    row.append(nameCell, usersCell, clientsCell, modeCell, actionsCell);
    return row;
  }

  async function saveAccessList(event) {
    event.preventDefault();
    setAccessListError("");
    const isUpdate = state.editingAccessListID !== null;
    const payload = {
      name: elements.accessListName.value.trim(),
      satisfyAny: elements.accessListSatisfyAny.checked,
      passAuth: elements.accessListPassAuth.checked,
      clients: collectAccessListClients(),
      users: collectAccessListUsers(),
    };
    elements.saveAccessListButton.disabled = true;
    elements.saveAccessListButton.textContent = t("accessListDialog.saving");
    try {
      const path = isUpdate ? `/api/access-lists/${state.editingAccessListID}` : "/api/access-lists";
      const result = await api(path, {
        method: isUpdate ? "PUT" : "POST",
        body: JSON.stringify(payload),
      });
      closeAccessListDialog();
      await loadAll();
      showToast(
        result.warning || t(isUpdate ? "accessListDialog.updated" : "accessListDialog.created"),
        result.warning ? "error" : "success",
      );
    } catch (error) {
      setAccessListError(error.message);
    } finally {
      elements.saveAccessListButton.disabled = false;
      elements.saveAccessListButton.textContent = t("accessListDialog.save");
    }
  }

  async function deleteAccessList(list) {
    const confirmed = window.confirm(t("accessLists.confirmDelete", { name: list.name }));
    if (!confirmed) return;
    try {
      await api(`/api/access-lists/${list.id}`, { method: "DELETE" });
      await loadAll();
      showToast(t("accessLists.deleted"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
    }
  }

  function setSettingsError(message) {
    elements.settingsFormError.textContent = message || "";
    elements.settingsFormError.hidden = !message;
  }

  function syncSettingsClearToken() {
    const clearing = elements.settingsClearCloudflareToken.checked;
    elements.settingsCloudflareToken.disabled = clearing;
    if (clearing) elements.settingsCloudflareToken.value = "";
  }

  function renderSettingsTokenUI() {
    const current = state.settings || {};
    const source = current.cloudflareTokenSource || "none";
    elements.settingsTokenStatus.textContent = t(`settings.tokenStatus.${source}`);
    elements.settingsCloudflareToken.placeholder = t(`settings.tokenPlaceholder.${source}`);
    elements.settingsClearTokenWrapper.hidden = source !== "stored";
    if (source !== "stored") elements.settingsClearCloudflareToken.checked = false;
    syncSettingsClearToken();
  }

  function renderSettingsSystem() {
    const system = state.system || {};
    elements.settingsVersion.textContent = system.version || "—";
    elements.settingsDataDir.textContent = system.dataDir || "—";
    elements.settingsNginxManaged.textContent = system.nginxManaged ? t("settings.enabled") : t("settings.disabled");
    elements.settingsNginxConfig.textContent = system.nginxConfig || "—";
    elements.settingsGeneratedConfig.textContent = system.nginxGeneratedConfig || "—";
    elements.settingsUpstreamTLS.textContent = system.verifyUpstreamTLS ? t("settings.enabled") : t("settings.disabled");
  }

  function renderSettingsForm() {
    const current = state.settings || {};
    elements.settingsAcmeEmail.value = current.acmeEmail || "";
    elements.settingsAcmeResolvers.value = (current.acmeDnsResolvers || []).join("\n");
    elements.settingsAcmeStaging.checked = Boolean(current.acmeStaging);
    elements.settingsCloudflareToken.value = "";
    elements.settingsClearCloudflareToken.checked = false;
    elements.settingsCloudflareToken.disabled = false;
    setSettingsError("");
    renderSettingsTokenUI();
    renderSettingsSystem();
  }

  function setSettingsEdgeSshError(message) {
    elements.settingsEdgeSshError.textContent = message || "";
    elements.settingsEdgeSshError.hidden = !message;
  }

  function renderSettingsEdgeSsh(payload) {
    const key = payload || {};
    elements.settingsEdgeSshPublicKey.value = key.publicKey || "";
    elements.settingsEdgeSshInstallCommand.value = key.installCommand || "";
  }

  async function loadEdgeSshKey() {
    try {
      const payload = await api("/api/edge-ssh-key");
      renderSettingsEdgeSsh(payload);
      setSettingsEdgeSshError("");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      if (error.status !== 503) setSettingsEdgeSshError(error.message);
    }
  }

  async function copySettingsEdgeSshCommand() {
    const text = elements.settingsEdgeSshInstallCommand.value;
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      elements.settingsEdgeSshInstallCommand.select();
      document.execCommand("copy");
    }
    showToast(t("hs.copiedToast"), "success");
  }

  async function rotateSettingsEdgeSshKey() {
    if (!window.confirm(t("settings.edgeSshRotateConfirm"))) return;
    setSettingsEdgeSshError("");
    try {
      const payload = await api("/api/edge-ssh-key/rotate", { method: "POST", body: "{}" });
      renderSettingsEdgeSsh(payload);
      showToast(t("settings.edgeSshRotated"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setSettingsEdgeSshError(error.message);
    }
  }

  async function loadSetupState() {
    try {
      const payload = await api("/api/setup/state");
      state.setupState = payload || null;
    } catch (error) {
      if (error.status === 401) {
        showLogin();
      }
    }
  }

  function maybeOpenSetupWizard() {
    if (!state.setupState || state.setupState.completed) return;
    if (elements.setupWizardDialog.open) return;
    openSetupWizard();
  }

  function setSetupError(message) {
    elements.setupWizardError.textContent = message || "";
    elements.setupWizardError.hidden = !message;
  }

  function setupOptionValue(value, allowed, fallback) {
    return allowed.includes(value) ? value : fallback;
  }

  function populateSetupSelects() {
    const form = state.setupForm;
    const profiles = ["lab-cgnat", "vps-gateway", "lan-public", "existing-tailnet", "manual"];
    const adminOptions = ["lan", "tailnet", "public-https", "loopback"];
    const meshOptions = ["existing-headscale", "existing-tailnet", "wireguard-only", "none"];
    const firewallOptions = ["keep", "local", "private", "public"];
    const fill = (select, values, prefix, current, fallback) => {
      if (!select) return;
      const selected = setupOptionValue(current || select.value, values, fallback);
      select.replaceChildren();
      for (const value of values) {
        const option = document.createElement("option");
        option.value = value;
        option.textContent = t(`${prefix}.${value}`);
        select.appendChild(option);
      }
      select.value = selected;
      if (select === elements.setupProfile) state.setupForm.profile = selected;
      if (select === elements.setupAdminAccess) state.setupForm.adminAccess = selected;
      if (select === elements.setupMeshPlan) state.setupForm.meshPlan = selected;
      if (select === elements.setupFirewallMode) state.setupForm.firewallMode = selected;
    };
    fill(elements.setupProfile, profiles, "setup.profile", form.profile, "manual");
    fill(elements.setupAdminAccess, adminOptions, "setup.admin", form.adminAccess, "lan");
    fill(elements.setupMeshPlan, meshOptions, "setup.mesh", form.meshPlan, "none");
    fill(elements.setupFirewallMode, firewallOptions, "setup.firewallMode", form.firewallMode, "local");
    updateSetupProfileHint();
  }

  function writeSetupForm() {
    const form = state.setupForm;
    if (elements.setupProfile) elements.setupProfile.value = form.profile || "manual";
    if (elements.setupAdminAccess) elements.setupAdminAccess.value = form.adminAccess || "lan";
    if (elements.setupMeshPlan) elements.setupMeshPlan.value = form.meshPlan || "none";
    if (elements.setupFirewallMode) elements.setupFirewallMode.value = form.firewallMode || "local";
    if (elements.setupDomain) elements.setupDomain.value = form.domain || "";
    if (elements.setupAcmeEmail) elements.setupAcmeEmail.value = form.acmeEmail || "";
    if (elements.setupCloudflareToken) elements.setupCloudflareToken.value = form.cloudflareApiToken || "";
    if (elements.setupLabSubnet) elements.setupLabSubnet.value = form.labSubnet || "";
    if (elements.setupNatInterface) elements.setupNatInterface.value = form.natInterface || "";
    if (elements.setupAllowedInterfaces) elements.setupAllowedInterfaces.value = form.allowedInterfaces || "";
    if (elements.setupAllowedNetworks) elements.setupAllowedNetworks.value = form.allowedNetworks || "";
    if (elements.setupHeadscaleApiUrl) elements.setupHeadscaleApiUrl.value = form.headscaleApiUrl || "";
    if (elements.setupHeadscaleLoginServer) elements.setupHeadscaleLoginServer.value = form.headscaleLoginServer || "";
    if (elements.setupHeadscaleApiKey) elements.setupHeadscaleApiKey.value = form.headscaleApiKey || "";
    updateSetupProfileHint();
    renderSetupAccessNote();
    renderSetupMeshFields();
  }

  function readSetupForm() {
    const form = state.setupForm;
    if (!elements.setupProfile) return form;
    form.profile = elements.setupProfile.value || form.profile || "manual";
    form.adminAccess = elements.setupAdminAccess.value || form.adminAccess || "lan";
    form.meshPlan = elements.setupMeshPlan.value || form.meshPlan || "none";
    form.firewallMode = elements.setupFirewallMode.value || form.firewallMode || "local";
    form.domain = elements.setupDomain.value.trim();
    form.acmeEmail = elements.setupAcmeEmail.value.trim();
    form.cloudflareApiToken = elements.setupCloudflareToken.value.trim();
    form.labSubnet = elements.setupLabSubnet.value.trim();
    form.natInterface = elements.setupNatInterface.value.trim();
    form.allowedInterfaces = elements.setupAllowedInterfaces.value;
    form.allowedNetworks = elements.setupAllowedNetworks.value;
    form.headscaleApiUrl = elements.setupHeadscaleApiUrl.value.trim();
    form.headscaleLoginServer = elements.setupHeadscaleLoginServer.value.trim();
    form.headscaleApiKey = elements.setupHeadscaleApiKey.value.trim();
    return form;
  }

  function updateSetupProfileHint() {
    if (!elements.setupProfileHint) return;
    const profile = state.setupForm.profile || elements.setupProfile?.value || "manual";
    elements.setupProfileHint.textContent = t(`setup.profileDesc.${profile}`);
  }

  function renderSetupAccessNote() {
    if (!elements.setupAccessNote) return;
    const access = state.setupForm.adminAccess || elements.setupAdminAccess?.value || "lan";
    elements.setupAccessNote.textContent = t(`setup.accessNote.${access}`);
  }

  function renderSetupMeshFields() {
    const mesh = state.setupForm.meshPlan || elements.setupMeshPlan?.value || "none";
    const advertises = mesh === "existing-headscale" || mesh === "existing-tailnet";
    elements.setupLabSubnetWrapper.hidden = !advertises;
    elements.setupHeadscaleFields.hidden = mesh !== "existing-headscale";
    if (mesh === "existing-headscale") {
      const configured = Boolean(state.setupPreflight?.headscale?.configured);
      elements.setupHeadscaleKeyHint.textContent = configured
        ? t("setup.headscaleKeyStored")
        : t("setup.headscaleKeyRequired");
    }
  }

  function splitSetupValue(value, separator) {
    return String(value || "").split(separator).map((item) => item.trim()).filter(Boolean);
  }

  function setupPayload() {
    const form = readSetupForm();
    return {
      profile: form.profile,
      adminAccess: form.adminAccess,
      meshPlan: form.meshPlan,
      domain: form.domain,
      acmeEmail: form.acmeEmail,
      cloudflareApiToken: form.cloudflareApiToken,
      labSubnet: form.labSubnet,
      firewallMode: form.firewallMode,
      allowedNetworks: splitSetupValue(form.allowedNetworks, /[\n,]+/),
      allowedInterfaces: splitSetupValue(form.allowedInterfaces, /[\n,]+/),
      natInterface: form.natInterface,
      headscaleApiUrl: form.headscaleApiUrl,
      headscaleLoginServer: form.headscaleLoginServer,
      headscaleApiKey: form.headscaleApiKey,
    };
  }

  function applySetupSuggested(preflight, force) {
    if (!preflight) return;
    const form = state.setupForm;
    if (!force && form.profile && form.profile !== "manual" && state.setupPreflight) {
      // Keep the user's current selections on a manual preflight refresh.
      if (elements.setupWizardDialog.open) renderSetupWizard();
      return;
    }
    const suggested = preflight.suggested || {};
    form.profile = suggested.profile || "manual";
    form.adminAccess = suggested.adminAccess || "lan";
    form.meshPlan = suggested.meshPlan || "none";
    form.firewallMode = suggested.firewallMode || "local";
    form.allowedInterfaces = (suggested.allowedInterfaces || []).join(", ");
    form.allowedNetworks = (suggested.allowedNetworks || []).join("\n");
    form.natInterface = suggested.natInterface || "";
    if (preflight.headscale?.configured) {
      form.headscaleApiUrl = preflight.headscale.apiUrl || "";
      form.headscaleLoginServer = preflight.headscale.loginServer || "";
    }
    if (!form.acmeEmail) form.acmeEmail = state.settings?.acmeEmail || "";
    populateSetupSelects();
    writeSetupForm();
    renderSetupWizard();
  }

  async function loadSetupPreflight(forceSuggested = false) {
    elements.setupPreflightRefresh.disabled = true;
    try {
      const payload = await api("/api/setup/preflight");
      state.setupPreflight = payload;
      if (forceSuggested) {
        applySetupSuggested(payload, true);
      }
      renderSetupWizard();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setSetupError(error.message);
    } finally {
      elements.setupPreflightRefresh.disabled = false;
    }
  }

  async function openSetupWizard(options = {}) {
    try {
      if (options.reset) {
        const reset = await api("/api/setup/reset", { method: "POST", body: "{}" });
        state.setupState = reset;
      }
      const current = state.setupState || {};
      state.setupForm = {
        ...state.setupForm,
        profile: current.profile || state.setupForm.profile || "manual",
        adminAccess: current.adminAccess || state.setupForm.adminAccess || "lan",
        meshPlan: current.meshPlan || state.setupForm.meshPlan || "none",
        domain: "",
        acmeEmail: state.setupForm.acmeEmail || state.settings?.acmeEmail || "",
        cloudflareApiToken: "",
        labSubnet: "",
        firewallMode: state.setupForm.firewallMode || "local",
        allowedInterfaces: "",
        allowedNetworks: "",
        natInterface: "",
        headscaleApiUrl: state.setupPreflight?.headscale?.apiUrl || current.apiUrl || "",
        headscaleLoginServer: state.setupPreflight?.headscale?.loginServer || "",
        headscaleApiKey: "",
      };
      state.setupPlan = null;
      state.setupResults = null;
      state.setupStep = 0;
      setSetupError("");
      populateSetupSelects();
      writeSetupForm();
      renderSetupWizard();
      if (!elements.setupWizardDialog.open) elements.setupWizardDialog.showModal();
      const suggestDefaults = !current.profile;
      await loadSetupPreflight(suggestDefaults);
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
    }
  }

  function clearSetupSecrets() {
    state.setupForm.cloudflareApiToken = "";
    state.setupForm.headscaleApiKey = "";
    if (elements.setupCloudflareToken) elements.setupCloudflareToken.value = "";
    if (elements.setupHeadscaleApiKey) elements.setupHeadscaleApiKey.value = "";
  }

  function closeSetupWizard() {
    if (elements.setupWizardDialog.open) elements.setupWizardDialog.close();
    state.setupStep = 0;
    state.setupPlan = null;
    state.setupResults = null;
    clearSetupSecrets();
    setSetupError("");
  }

  function setupWarningTitle(code) {
    const key = `setup.warn.${code}`;
    const value = t(key);
    return value === key ? code : value;
  }

  function renderSetupWarnings(container, warnings) {
    if (!container) return;
    container.replaceChildren();
    const list = Array.isArray(warnings) ? warnings : [];
    if (list.length === 0) {
      container.hidden = true;
      return;
    }
    container.hidden = false;
    for (const warning of list) {
      const item = document.createElement("div");
      const severity = warning.severity || "warning";
      item.className = `dashboard-alert dashboard-alert--${severity === "error" ? "error" : severity === "info" ? "info" : "warning"}`;
      const strong = document.createElement("strong");
      strong.textContent = setupWarningTitle(warning.code);
      item.appendChild(strong);
      if (warning.detail) {
        const detail = document.createElement("span");
        detail.textContent = warning.detail;
        item.appendChild(detail);
      }
      container.appendChild(item);
    }
  }

  function setupPill(status) {
    const pill = document.createElement("span");
    const tone = status === "ok" || status === "ready" || status === "unchanged" ? "success"
      : status === "failed" || status === "blocked" ? "danger"
        : status === "warning" ? "warning"
          : "loading";
    pill.className = `status status--${tone}`;
    const labels = {
      ok: "setup.result.ok", failed: "setup.result.failed", warning: "setup.result.warning",
      skipped: "setup.result.skipped", unchanged: "setup.result.unchanged",
      ready: "setup.actionStatus.ready",
      blocked: "setup.actionStatus.blocked", manual: "setup.actionStatus.manual",
    };
    pill.textContent = t(labels[status] || "setup.result.skipped");
    return pill;
  }

  function renderSetupPreflight() {
    if (!elements.setupPreflightSummary) return;
    elements.setupPreflightSummary.replaceChildren();
    const preflight = state.setupPreflight;
    if (!preflight) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = t("setup.preflightLoading");
      elements.setupPreflightSummary.appendChild(empty);
      elements.setupPreflightWarnings.hidden = true;
      return;
    }
    const addCard = (labelKey, value, detail = "") => {
      const card = document.createElement("div");
      card.className = "setup-preflight-card";
      const label = document.createElement("span");
      label.className = "setup-preflight-card__label";
      label.textContent = t(labelKey);
      const strong = document.createElement("strong");
      strong.textContent = value || "—";
      card.append(label, strong);
      if (detail) {
        const small = document.createElement("small");
        small.className = "muted";
        small.textContent = detail;
        card.appendChild(small);
      }
      elements.setupPreflightSummary.appendChild(card);
    };
    const pre = "setup.preflight";
    addCard(`${pre}.host`, preflight.hostname, [preflight.os, preflight.kernel, preflight.arch].filter(Boolean).join(" · "));
    addCard(`${pre}.network`, t(`setup.network.${preflight.networkClass || "unknown"}`), [preflight.defaultInterface || "—", preflight.wanAddress || "—"].join(" · "));
    addCard(`${pre}.panel`, preflight.panel?.listenAddr || "—", preflight.panel?.loopbackOnly ? t("setup.preflight.loopbackOnly") : t("setup.preflight.loopbackNo"));
    const nginx = preflight.nginx || {};
    addCard(`${pre}.nginx`, nginx.managed ? (nginx.ready ? t("setup.preflight.ready") : t("setup.preflight.notReady")) : t("setup.preflight.disabled"), nginx.lastError || nginx.config || "");
    const fw = preflight.firewall || {};
    const fwDetail = fw.supported ? [fw.allowedInterfaces?.join(", "), fw.allowedNetworks?.join(", "), fw.natInterface].filter(Boolean).join(" · ") : "";
    addCard(`${pre}.firewall`, fw.supported ? (fw.mode || "—") : t("setup.preflight.unsupported"), fwDetail);
    const ts = preflight.tailscale || {};
    addCard(`${pre}.tailscale`, ts.installed ? (ts.connected ? t("setup.preflight.connected") : t("setup.preflight.notConnected")) : t("setup.preflight.notInstalled"), (ts.ips || []).join(", "));
    const hs = preflight.headscale || {};
    addCard(`${pre}.headscale`, hs.configured ? (hs.connected ? t("setup.preflight.connected") : t("setup.preflight.notConnected")) : t("setup.preflight.disabled"), hs.version || hs.apiUrl || hs.error || "");
    const wg = preflight.wireguard || {};
    addCard(`${pre}.wireguard`, wg.supported ? (wg.enabled ? t("setup.preflight.enabled") : t("setup.preflight.disabled")) : t("setup.preflight.unsupported"), wg.interfaceName ? `${wg.interfaceName}:${wg.listenPort || ""}` : "");
    const wan = preflight.wan || {};
    addCard(`${pre}.wan`, wan.supported ? (wan.connected ? t("setup.preflight.connected") : t("setup.preflight.notConnected")) : t("setup.preflight.unsupported"), wan.address || wan.interface || "");
    const interfaceText = (preflight.interfaces || [])
      .map((iface) => `${iface.name}: ${(iface.addresses || []).join(", ") || "—"}`)
      .join("\n");
    if (interfaceText) {
      addCard(`${pre}.interfaces`, t("setup.preflight.detectedInterfaces"), interfaceText);
      const lastCard = elements.setupPreflightSummary.lastElementChild;
      if (lastCard) lastCard.classList.add("setup-preflight-card--wide");
      const small = lastCard?.querySelector("small");
      if (small) small.style.whiteSpace = "pre-line";
    }
    renderSetupWarnings(elements.setupPreflightWarnings, preflight.warnings || []);
  }

  function renderSetupPlan() {
    if (!elements.setupPlanActions) return;
    elements.setupPlanActions.replaceChildren();
    elements.setupPlanWarnings.hidden = true;
    const plan = state.setupPlan;
    if (!plan) return;
    elements.setupReviewSummary.textContent = `${t(`setup.profile.${plan.profile}`)} · ${t(`setup.admin.${plan.adminAccess}`)} · ${t(`setup.mesh.${plan.meshPlan}`)}${plan.firewallMode && plan.firewallMode !== "keep" ? ` · ${t(`setup.firewallMode.${plan.firewallMode === "vpn" ? "private" : plan.firewallMode}`)}` : ""}`;
    renderSetupWarnings(elements.setupPlanWarnings, plan.warnings || []);
    for (const action of (plan.actions || [])) {
      const item = document.createElement("div");
      item.className = "setup-plan-item";
      item.appendChild(setupPill(action.status));
      const text = document.createElement("div");
      const strong = document.createElement("strong");
      strong.textContent = t(`setup.action.${action.id}`);
      text.appendChild(strong);
      if (action.detail) {
        const detail = document.createElement("small");
        detail.className = "muted";
        detail.textContent = action.detail;
        text.appendChild(detail);
      }
      item.appendChild(text);
      elements.setupPlanActions.appendChild(item);
    }
    elements.setupApplyButton.disabled = (plan.warnings || []).some((warning) => warning.severity === "error");
  }

  async function loadSetupPlan() {
    const payload = await api("/api/setup/plan", { method: "POST", body: JSON.stringify(setupPayload()) });
    state.setupPlan = payload;
  }

  function renderSetupResults() {
    if (!elements.setupResultList) return;
    elements.setupResultList.replaceChildren();
    const results = state.setupResults;
    if (!results) return;
    for (const result of (results.results || [])) {
      const item = document.createElement("div");
      item.className = "setup-plan-item";
      item.appendChild(setupPill(result.status));
      const text = document.createElement("div");
      const strong = document.createElement("strong");
      strong.textContent = t(`setup.action.${result.id}`);
      text.appendChild(strong);
      if (result.detail) {
        const detail = document.createElement("small");
        detail.className = "muted";
        detail.textContent = result.detail;
        text.appendChild(detail);
      }
      item.appendChild(text);
      elements.setupResultList.appendChild(item);
    }
    renderSetupWarnings(elements.setupResultWarnings, results.warnings || []);
    const pending = Boolean(results.securePending);
    elements.setupPendingBox.hidden = !pending;
    if (pending) {
      elements.setupPendingDeadline.textContent = results.pendingDeadline
        ? t("setup.pendingDeadline", { time: formatHsTime(results.pendingDeadline) })
        : "";
    }
  }

  function renderSetupWizard() {
    const steps = [
      elements.setupStepWelcome, elements.setupStepPreflight, elements.setupStepAccess,
      elements.setupStepMesh, elements.setupStepFirewall, elements.setupStepReview,
      elements.setupStepResults,
    ];
    steps.forEach((step, index) => {
      if (step) step.hidden = index !== state.setupStep;
    });
    const total = 6;
    if (state.setupStep >= 6) {
      elements.setupWizardProgress.textContent = t("setup.progressDone");
    } else {
      elements.setupWizardProgress.textContent = t("setup.progress", { current: state.setupStep + 1, total });
    }
    elements.setupBackButton.hidden = state.setupStep === 0 || state.setupStep >= 6;
    elements.setupNextButton.hidden = state.setupStep >= 5;
    elements.setupApplyButton.hidden = state.setupStep !== 5;
    elements.setupFinishButton.hidden = state.setupStep !== 6;
    elements.setupSkipButton.hidden = state.setupStep >= 6;
    elements.setupWizardTitle.textContent = state.setupStep === 6 ? t("setup.doneTitle") : t("setup.title");
    updateSetupProfileHint();
    renderSetupAccessNote();
    renderSetupMeshFields();
    renderSetupPreflight();
    if (state.setupStep === 5) renderSetupPlan();
    if (state.setupStep === 6) renderSetupResults();
  }

  function setupGoToStep(step) {
    state.setupStep = Math.max(0, Math.min(6, step));
    setSetupError("");
    renderSetupWizard();
  }

  async function setupNextStep() {
    readSetupForm();
    setSetupError("");
    if (state.setupStep < 0 || state.setupStep >= 5) return;
    if (state.setupStep === 0 && !state.setupForm.profile) {
      setSetupError(t("setup.profileRequired"));
      return;
    }
    if (state.setupStep === 4) {
      elements.setupNextButton.disabled = true;
      try {
        await loadSetupPlan();
        setupGoToStep(5);
      } catch (error) {
        if (error.status === 401) {
          showLogin();
          return;
        }
        setSetupError(error.message);
      } finally {
        elements.setupNextButton.disabled = false;
      }
      return;
    }
    setupGoToStep(state.setupStep + 1);
  }

  async function applySetupWizard() {
    if (state.setupLoading) return;
    readSetupForm();
    setSetupError("");
    elements.setupPlanError.hidden = true;
    state.setupLoading = true;
    elements.setupApplyButton.disabled = true;
    elements.setupApplyButton.textContent = t("setup.applying");
    try {
      const payload = await api("/api/setup/apply", { method: "POST", body: JSON.stringify(setupPayload()) });
      state.setupResults = payload;
      state.setupPlan = null;
      clearSetupSecrets();
      setupGoToStep(6);
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      elements.setupPlanError.textContent = error.message;
      elements.setupPlanError.hidden = false;
    } finally {
      state.setupLoading = false;
      elements.setupApplyButton.disabled = false;
      elements.setupApplyButton.textContent = t("setup.apply");
    }
  }

  async function confirmSetupFirewall() {
    elements.setupConfirmFirewall.disabled = true;
    try {
      await api("/api/firewall/secure/confirm", { method: "POST", body: "{}" });
      if (state.setupResults) state.setupResults.securePending = false;
      elements.setupPendingBox.hidden = true;
      showToast(t("fw.confirmedToast"), "success");
      await loadFirewall();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
    } finally {
      elements.setupConfirmFirewall.disabled = false;
    }
  }

  async function finishSetupWizard() {
    try {
      const payload = await api("/api/setup/complete", { method: "POST", body: JSON.stringify({ skipped: false }) });
      state.setupState = payload;
      closeSetupWizard();
      showToast(t("setup.appliedToast"), "success");
      await loadAll();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setSetupError(error.message);
    }
  }

  async function skipSetupWizard() {
    try {
      const payload = await api("/api/setup/complete", { method: "POST", body: JSON.stringify({ skipped: true }) });
      state.setupState = payload;
      closeSetupWizard();
      showToast(t("setup.skippedToast"), "info");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setSetupError(error.message);
    }
  }

  async function loadSettings() {
    try {
      const payload = await api("/api/settings");
      state.settings = payload.settings || null;
      state.system = payload.system || null;
      renderSettingsForm();
      await loadEdgeSshKey();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
    }
  }

  async function saveSettings(event) {
    event.preventDefault();
    setSettingsError("");
    const resolvers = elements.settingsAcmeResolvers.value
      .split(/[\n,]/)
      .map((value) => value.trim())
      .filter(Boolean);
    const payload = {
      acmeEmail: elements.settingsAcmeEmail.value.trim(),
      acmeStaging: elements.settingsAcmeStaging.checked,
      acmeDnsResolvers: resolvers,
      cloudflareApiToken: elements.settingsCloudflareToken.value.trim(),
      clearCloudflareApiToken: elements.settingsClearCloudflareToken.checked,
    };
    elements.settingsSaveButton.disabled = true;
    elements.settingsSaveButton.textContent = t("settings.saving");
    try {
      const result = await api("/api/settings", {
        method: "PUT",
        body: JSON.stringify(payload),
      });
      state.settings = result.settings || null;
      state.system = result.system || null;
      renderSettingsForm();
      await loadCertificates();
      showToast(t("settings.saved"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setSettingsError(error.message);
    } finally {
      elements.settingsSaveButton.disabled = false;
      elements.settingsSaveButton.textContent = t("settings.save");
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
    const locale = state.locale === "tr" ? "tr-TR" : state.locale;
    return date.toLocaleString(locale, { dateStyle: "medium", timeStyle: "short" });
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
    provider.textContent = t("certs.providerMeta", { id: cert.id, provider: cert.provider || "cloudflare" });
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
      status.textContent = t("certs.statusReady");
    } else if (cert.status === "error") {
      status.className = "status status--danger";
      status.textContent = t("certs.statusError");
    } else {
      status.className = "status status--warning";
      status.textContent = t("certs.statusPending");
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
      remaining.textContent = days < 0 ? t("certs.expiryExpired") : t("certs.expiryDays", { days });
    } else {
      remaining.textContent = t("certs.notIssuedYet");
    }
    expiryCell.append(expiry, remaining);

    const actionsCell = document.createElement("td");
    const actions = document.createElement("div");
    actions.className = "row-actions";

    if (cert.provider !== "custom") {
      const renewButton = document.createElement("button");
      renewButton.type = "button";
      renewButton.className = "icon-button";
      renewButton.title = t("certs.renewTitle");
      renewButton.setAttribute("aria-label", t("certs.renewAria", { name: cert.name }));
      renewButton.textContent = "↻";
      renewButton.addEventListener("click", () => renewCertificate(cert));
      actions.append(renewButton);
    }

    const deleteButton = document.createElement("button");
    deleteButton.type = "button";
    deleteButton.className = "icon-button icon-button--danger";
    deleteButton.title = t("certs.deleteTitle");
    deleteButton.setAttribute("aria-label", t("certs.deleteAria", { name: cert.name }));
    deleteButton.textContent = "×";
    deleteButton.addEventListener("click", () => deleteCertificate(cert));

    actions.append(deleteButton);
    actionsCell.append(actions);
    row.append(nameCell, domainsCell, statusCell, expiryCell, actionsCell);
    return row;
  }

  function openCertDialog() {
    elements.certForm.reset();
    setCertError("");
    elements.certEmail.value = state.settings?.acmeEmail || state.user?.email || "";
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
      setCertError(t("certs.domainRequired"));
      return;
    }

    elements.saveCertButton.disabled = true;
    elements.saveCertButton.textContent = t("certs.issuing");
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
      showToast(t("certs.issued"), "success");
    } catch (error) {
      setCertError(error.message);
      await loadCertificates();
    } finally {
      elements.saveCertButton.disabled = false;
      elements.saveCertButton.textContent = t("certDialog.save");
    }
  }

  async function renewCertificate(cert) {
    const confirmed = window.confirm(t("certs.confirmRenew", { name: cert.name }));
    if (!confirmed) return;
    try {
      const result = await api(`/api/certificates/${cert.id}/renew`, {
        method: "POST",
        body: "{}",
      });
      await loadAll();
      showToast(result.warning || t("certs.renewed"), result.warning ? "error" : "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      await loadCertificates();
      showToast(error.message, "error");
    }
  }

  function setCustomCertError(message) {
    elements.customCertFormError.textContent = message || "";
    elements.customCertFormError.hidden = !message;
  }

  function openCustomCertDialog() {
    elements.customCertForm.reset();
    setCustomCertError("");
    elements.customCertDialog.showModal();
    window.setTimeout(() => elements.customCertName.focus(), 0);
  }

  function closeCustomCertDialog() {
    if (elements.customCertDialog.open) elements.customCertDialog.close();
    elements.customCertForm.reset();
    setCustomCertError("");
  }

  async function loadPemFileInto(input, target) {
    const file = input.files && input.files[0];
    if (!file) return;
    try {
      target.value = await file.text();
    } catch (error) {
      setCustomCertError(error.message || String(error));
    }
  }

  async function saveCustomCertificate(event) {
    event.preventDefault();
    setCustomCertError("");
    const name = elements.customCertName.value.trim();
    const certificatePem = elements.customCertPEM.value.trim();
    const privateKeyPem = elements.customCertKey.value.trim();
    const embeddedKey = /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(certificatePem);
    if (!name || !certificatePem || (!privateKeyPem && !embeddedKey)) {
      setCustomCertError(t("customCert.fieldsRequired"));
      return;
    }
    elements.saveCustomCertButton.disabled = true;
    elements.saveCustomCertButton.textContent = t("customCert.saving");
    try {
      await api("/api/certificates/custom", {
        method: "POST",
        body: JSON.stringify({ name, certificatePem, privateKeyPem }),
      });
      closeCustomCertDialog();
      await loadAll();
      showToast(t("customCert.uploaded"), "success");
    } catch (error) {
      setCustomCertError(error.message);
    } finally {
      elements.saveCustomCertButton.disabled = false;
      elements.saveCustomCertButton.textContent = t("customCert.save");
    }
  }

  async function deleteCertificate(cert) {
    const confirmed = window.confirm(t("certs.confirmDelete", { name: cert.name }));
    if (!confirmed) return;
    try {
      await api(`/api/certificates/${cert.id}`, { method: "DELETE" });
      await loadAll();
      showToast(t("certs.deleted"), "success");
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
    websocket.textContent = host.websocketEnabled ? t("hosts.websocketEnabled") : t("hosts.websocketHttp");
    forwardCell.append(forward, websocket);

    const statusCell = document.createElement("td");
    const status = document.createElement("span");
    status.className = `status ${host.enabled ? "status--success" : "status--warning"}`;
    status.textContent = host.enabled ? t("hosts.active") : t("hosts.inactive");
    statusCell.append(status);
    if (host.certificateId) {
      const cert = state.certificates.find((item) => item.id === host.certificateId);
      const sslInfo = document.createElement("span");
      sslInfo.className = "cell-subtitle";
      sslInfo.textContent = cert
        ? t(host.forceSSL ? "hosts.sslWithRedirect" : "hosts.sslName", { name: cert.name })
        : t("hosts.sslId", { id: host.certificateId });
      statusCell.append(sslInfo);
    }
    if (host.accessListId) {
      const accessList = state.accessLists.find((item) => item.id === host.accessListId);
      const accessInfo = document.createElement("span");
      accessInfo.className = "cell-subtitle";
      accessInfo.textContent = t("hosts.accessListInfo", {
        name: accessList ? accessList.name : `#${host.accessListId}`,
      });
      statusCell.append(accessInfo);
    }

    const actionsCell = document.createElement("td");
    const actions = document.createElement("div");
    actions.className = "row-actions";

    const editButton = document.createElement("button");
    editButton.type = "button";
    editButton.className = "icon-button";
    editButton.title = t("hosts.editTitle");
    editButton.setAttribute("aria-label", t("hosts.editAria", { name: host.name }));
    editButton.textContent = "✎";
    editButton.addEventListener("click", () => openHostDialog(host));

    const deleteButton = document.createElement("button");
    deleteButton.type = "button";
    deleteButton.className = "icon-button icon-button--danger";
    deleteButton.title = t("hosts.deleteTitle");
    deleteButton.setAttribute("aria-label", t("hosts.deleteAria", { name: host.name }));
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
    nameInput.placeholder = t("hostDialog.headerName");
    nameInput.maxLength = 128;
    nameInput.value = header.name || "";
    nameInput.setAttribute("aria-label", t("hostDialog.headerName"));

    const valueInput = document.createElement("input");
    valueInput.type = "text";
    valueInput.className = "header-row__value";
    valueInput.placeholder = t("hostDialog.headerValue");
    valueInput.maxLength = 2048;
    valueInput.value = header.value || "";
    valueInput.setAttribute("aria-label", t("hostDialog.headerValue"));

    const removeButton = document.createElement("button");
    removeButton.type = "button";
    removeButton.className = "icon-button icon-button--danger";
    removeButton.title = t("hostDialog.removeHeader");
    removeButton.setAttribute("aria-label", t("hostDialog.removeHeader"));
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

  async function loadEdgeNodes() {
    try {
      const payload = await api("/api/edge-nodes");
      state.edgeNodes = Array.isArray(payload.nodes) ? payload.nodes : [];
      renderEdgeNodes();
      if (elements.hostDialog.open) {
        const selected = Number(elements.hostNode.value) || 0;
        populateHostNodeOptions(selected);
      }
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      if (error.status !== 503) showToast(error.message, "error");
    }
  }

  function setEdgeNodeError(message) {
    elements.edgeNodeError.textContent = message || "";
    elements.edgeNodeError.hidden = !message;
  }

  function populateHostNodeOptions(selectedID) {
    elements.hostNode.replaceChildren();
    const local = document.createElement("option");
    local.value = "0";
    local.textContent = t("hostDialog.nodeLocal");
    elements.hostNode.appendChild(local);
    for (const node of state.edgeNodes || []) {
      const option = document.createElement("option");
      option.value = String(node.id);
      option.textContent = `${node.name} (${node.url})`;
      elements.hostNode.appendChild(option);
    }
    elements.hostNode.value = String(selectedID || 0);
    if (elements.hostNode.value !== String(selectedID || 0)) {
      elements.hostNode.value = "0";
    }
  }

  function renderEdgeNodes() {
    const nodes = state.edgeNodes || [];
    elements.edgeNodesList.replaceChildren();
    if (nodes.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = t("edge.noNodes");
      elements.edgeNodesList.appendChild(empty);
      return;
    }
    for (const node of nodes) {
      const row = document.createElement("div");
      row.className = "hs-policy-row";
      const name = document.createElement("strong");
      name.textContent = node.name;
      const value = document.createElement("span");
      value.className = "hs-policy-value";
      const parts = [node.url];
      if (node.version) parts.push(node.version);
      if (node.lastSeenAt) parts.push(formatHsTime(node.lastSeenAt));
      if (node.lastError) parts.push(node.lastError);
      value.textContent = parts.join(" · ");
      const test = document.createElement("button");
      test.type = "button";
      test.className = "button button--ghost button--small";
      test.textContent = t("edge.test");
      test.addEventListener("click", () => testEdgeNode(node));
      const sync = document.createElement("button");
      sync.type = "button";
      sync.className = "button button--ghost button--small";
      sync.textContent = t("edge.sync");
      sync.addEventListener("click", () => syncEdgeNode(node));
      const deploy = document.createElement("button");
      deploy.type = "button";
      deploy.className = "button button--ghost button--small";
      deploy.textContent = t("edge.deployButton");
      deploy.addEventListener("click", () => openEdgeDeployDialog(node));
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "button button--ghost button--small";
      remove.textContent = t("hs.delete");
      remove.addEventListener("click", () => deleteEdgeNode(node));
      row.append(name, value, test, sync, deploy, remove);
      elements.edgeNodesList.appendChild(row);
    }
  }

  function showEdgeNodeKey(publicKey, installCommand) {
    elements.edgeNodePublicKey.value = publicKey || "";
    elements.edgeNodeInstallCommand.value = installCommand || "";
    elements.edgeNodeKeyPanel.hidden = !publicKey;
  }

  function setEdgeProvError(message) {
    elements.edgeProvError.textContent = message || "";
    elements.edgeProvError.hidden = !message;
  }

  function setEdgeProvStatus(message) {
    elements.edgeProvStatus.textContent = message || "";
    elements.edgeProvStatus.hidden = !message;
  }

  function populateEdgeProvHeadscaleUsers() {
    const select = elements.edgeProvHeadscaleUser;
    const current = select.value;
    const users = Array.isArray(state.headscaleUsers) && state.headscaleUsers.length > 0
      ? state.headscaleUsers
      : [{ name: "default" }];
    select.replaceChildren();
    for (const user of users) {
      const option = document.createElement("option");
      option.value = user.name;
      option.textContent = user.name;
      select.appendChild(option);
    }
    if (current && users.some((user) => user.name === current)) {
      select.value = current;
    }
  }

  function edgeProvisionBody() {
    return {
      host: elements.edgeProvHost.value.trim(),
      port: Number(elements.edgeProvPort.value) || 22,
      user: elements.edgeProvUser.value.trim(),
      password: elements.edgeProvPassword.value,
      hostKeyFingerprint: elements.edgeProvFingerprint.value.trim(),
      acceptNewHostKey: elements.edgeProvAcceptKey.checked,
    };
  }

  async function testEdgeProvisionSSH() {
    setEdgeProvError("");
    setEdgeProvStatus(t("edgeProv.testing"));
    elements.edgeProvTest.disabled = true;
    try {
      const payload = await api("/api/edge-nodes/preflight", {
        method: "POST",
        body: JSON.stringify(edgeProvisionBody()),
      });
      const result = payload.preflight || {};
      if (result.hostKeyFingerprint && !elements.edgeProvFingerprint.value.trim()) {
        elements.edgeProvFingerprint.value = result.hostKeyFingerprint;
      }
      setEdgeProvStatus(t("edgeProv.testOk", {
        arch: result.architecture || "—",
        archMatch: result.archMatch ? t("edgeProv.yes") : t("edgeProv.no"),
        nginx: result.nginxInstalled ? t("edgeProv.yes") : t("edgeProv.no"),
        tailscale: result.tailscaleInstalled ? t("edgeProv.yes") : t("edgeProv.no"),
        fingerprint: result.hostKeyFingerprint || "—",
      }));
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setEdgeProvStatus("");
      const match = String(error.message || "").match(/SHA256:[A-Za-z0-9+/=]+/);
      if (match && !elements.edgeProvFingerprint.value.trim()) {
        elements.edgeProvFingerprint.value = match[0];
      }
      setEdgeProvError(error.message);
    } finally {
      elements.edgeProvTest.disabled = false;
    }
  }

  async function submitEdgeProvision(event) {
    event.preventDefault();
    setEdgeProvError("");
    setEdgeProvStatus(t("edgeProv.deploying"));
    elements.edgeProvSubmit.disabled = true;
    const name = elements.edgeProvName.value.trim();
    const body = {
      name,
      ...edgeProvisionBody(),
      headscaleUser: elements.edgeProvHeadscaleUser.value || "default",
      headscaleExpiration: "24h",
    };
    try {
      const payload = await api("/api/edge-nodes/provision", {
        method: "POST",
        body: JSON.stringify(body),
      });
      if (payload.token) {
        elements.edgeNodeToken.value = payload.token;
        elements.edgeNodeTokenPanel.hidden = false;
      }
      if (payload.sshPublicKey) {
        showEdgeNodeKey(payload.sshPublicKey, payload.sshInstallCommand || "");
      }
      const nodeURL = payload.node?.url || "";
      setEdgeProvStatus(t("edgeProv.deployed", { url: nodeURL }));
      elements.edgeProvName.value = "";
      elements.edgeProvHost.value = "";
      await loadEdgeNodes();
      showToast(t("edgeProv.deployedToast", { name }), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setEdgeProvStatus("");
      setEdgeProvError(error.message);
    } finally {
      elements.edgeProvSubmit.disabled = false;
    }
  }

  function openEdgeNodesDialog() {
    setEdgeNodeError("");
    setEdgeProvError("");
    setEdgeProvStatus("");
    elements.edgeNodeTokenPanel.hidden = true;
    elements.edgeNodeToken.value = "";
    showEdgeNodeKey("", "");
    populateEdgeProvHeadscaleUsers();
    if (state.headscaleStatus?.configured && state.headscaleStatus?.connected && (!state.headscaleUsers || state.headscaleUsers.length === 0)) {
      loadHeadscale().then(populateEdgeProvHeadscaleUsers).catch(() => {});
    }
    elements.edgeNodesDialog.showModal();
    loadEdgeNodes();
  }

  function closeEdgeNodesDialog() {
    if (elements.edgeNodesDialog.open) elements.edgeNodesDialog.close();
    elements.edgeNodeToken.value = "";
    elements.edgeNodeTokenPanel.hidden = true;
    showEdgeNodeKey("", "");
  }

  async function openEdgeNodeKey(node) {
    try {
      const payload = await api(`/api/edge-nodes/${node.id}/ssh-key`);
      showEdgeNodeKey(payload.publicKey || "", payload.installCommand || "");
      elements.edgeNodeKeyPanel.scrollIntoView({ block: "nearest" });
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setEdgeNodeError(error.message);
    }
  }

  async function copyEdgeNodeInstallCommand() {
    const text = elements.edgeNodeInstallCommand.value;
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      elements.edgeNodeInstallCommand.select();
      document.execCommand("copy");
    }
    showToast(t("hs.copiedToast"), "success");
  }

  function setEdgeDeployError(message) {
    elements.edgeDeployError.textContent = message || "";
    elements.edgeDeployError.hidden = !message;
  }

  function openEdgeDeployDialog(node) {
    state.edgeDeployNode = node;
    elements.edgeDeployForm.reset();
    elements.edgeDeployPort.value = "22";
    elements.edgeDeployUser.value = "root";
    elements.edgeDeployTitle.textContent = t("edgeDeploy.titleFor", { name: node.name });
    setEdgeDeployError("");
    elements.edgeDeployDialog.showModal();
    window.setTimeout(() => elements.edgeDeployHost.focus(), 0);
  }

  function closeEdgeDeployDialog() {
    if (elements.edgeDeployDialog.open) elements.edgeDeployDialog.close();
    elements.edgeDeployForm.reset();
    state.edgeDeployNode = null;
  }

  async function submitEdgeDeploy(event) {
    event.preventDefault();
    const node = state.edgeDeployNode;
    if (!node) return;
    setEdgeDeployError("");
    elements.submitEdgeDeployButton.disabled = true;
    elements.submitEdgeDeployButton.textContent = t("edgeDeploy.deploying");
    try {
      const payload = await api(`/api/edge-nodes/${node.id}/deploy`, {
        method: "POST",
        body: JSON.stringify({
          host: elements.edgeDeployHost.value.trim(),
          port: Number(elements.edgeDeployPort.value) || 22,
          user: elements.edgeDeployUser.value.trim(),
          password: elements.edgeDeployPassword.value,
          privateKey: elements.edgeDeployPrivateKey.value,
          hostKeyFingerprint: elements.edgeDeployFingerprint.value.trim(),
          acceptNewHostKey: elements.edgeDeployAcceptKey.checked,
        }),
      });
      closeEdgeDeployDialog();
      await loadEdgeNodes();
      showToast(t("edgeDeploy.deployedToast", { name: node.name }), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setEdgeDeployError(error.message);
    } finally {
      elements.submitEdgeDeployButton.disabled = false;
      elements.submitEdgeDeployButton.textContent = t("edgeDeploy.submit");
    }
  }

  async function createEdgeNode(event) {
    event.preventDefault();
    setEdgeNodeError("");
    const name = elements.edgeNodeName.value.trim();
    const url = elements.edgeNodeURL.value.trim();
    if (!name || !url) {
      setEdgeNodeError(t("edge.fieldsRequired"));
      return;
    }
    elements.edgeNodeAdd.disabled = true;
    try {
      const payload = await api("/api/edge-nodes", {
        method: "POST",
        body: JSON.stringify({ name, url }),
      });
      elements.edgeNodeName.value = "";
      elements.edgeNodeURL.value = "";
      if (payload.token) {
        elements.edgeNodeToken.value = payload.token;
        elements.edgeNodeTokenPanel.hidden = false;
      }
      if (payload.sshPublicKey) {
        showEdgeNodeKey(payload.sshPublicKey, payload.sshInstallCommand || "");
      }
      await loadEdgeNodes();
      showToast(t("edge.createdToast", { name }), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setEdgeNodeError(error.message);
    } finally {
      elements.edgeNodeAdd.disabled = false;
    }
  }

  async function testEdgeNode(node) {
    try {
      const payload = await api(`/api/edge-nodes/${node.id}/test`, { method: "POST", body: "" });
      if (payload.node) {
        const index = state.edgeNodes.findIndex((item) => item.id === node.id);
        if (index >= 0) state.edgeNodes[index] = payload.node;
      }
      renderEdgeNodes();
      showToast(t("edge.testOkToast", { name: node.name }), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
      await loadEdgeNodes();
    }
  }

  async function syncEdgeNode(node) {
    try {
      const payload = await api(`/api/edge-nodes/${node.id}/sync`, { method: "POST", body: "" });
      if (payload.node) {
        const index = state.edgeNodes.findIndex((item) => item.id === node.id);
        if (index >= 0) state.edgeNodes[index] = payload.node;
      }
      renderEdgeNodes();
      showToast(t("edge.syncedToast", { name: node.name }), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
      await loadEdgeNodes();
    }
  }

  async function deleteEdgeNode(node) {
    if (!window.confirm(t("edge.deleteConfirm", { name: node.name }))) return;
    try {
      await api(`/api/edge-nodes/${node.id}`, { method: "DELETE", body: "" });
      await loadEdgeNodes();
      showToast(t("edge.deletedToast"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setEdgeNodeError(error.message);
    }
  }

  async function copyEdgeNodeToken() {
    const text = elements.edgeNodeToken.value;
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      elements.edgeNodeToken.select();
      document.execCommand("copy");
    }
    showToast(t("hs.copiedToast"), "success");
  }

  function populateHostCertificateOptions(selectedID) {
    elements.hostCertificate.replaceChildren();
    const none = document.createElement("option");
    none.value = "0";
    none.textContent = t("hostDialog.certificateNone");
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

  function populateHostAccessListOptions(selectedID) {
    elements.hostAccessList.replaceChildren();
    const none = document.createElement("option");
    none.value = "0";
    none.textContent = t("hostDialog.accessListNone");
    elements.hostAccessList.append(none);
    for (const list of state.accessLists) {
      const option = document.createElement("option");
      option.value = String(list.id);
      option.textContent = list.name;
      elements.hostAccessList.append(option);
    }
    elements.hostAccessList.value = String(selectedID || 0);
    if (elements.hostAccessList.value !== String(selectedID || 0)) {
      elements.hostAccessList.value = "0";
    }
  }

  function openHostDialog(host = null) {
    state.editingHostID = host?.id || null;
    elements.hostForm.reset();
    setFormError("");
    elements.customHeadersList.replaceChildren();
    elements.advancedConfig.value = "";
    elements.hostDialogTitle.textContent = host ? t("hostDialog.editTitle") : t("hostDialog.newTitle");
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
    populateHostNodeOptions(host?.nodeId || 0);
    populateHostCertificateOptions(host?.certificateId || 0);
    populateHostAccessListOptions(host?.accessListId || 0);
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
    elements.saveHostButton.textContent = t("hostDialog.saving");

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
      accessListId: Number(elements.hostAccessList.value) || 0,
      advancedConfig: elements.advancedConfig.value.trim(),
      customHeaders: collectCustomHeaders(),
      nodeId: Number(elements.hostNode.value) || 0,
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
        result.warning || t(isUpdate ? "hostDialog.updated" : "hostDialog.created"),
        result.warning ? "error" : "success",
      );
    } catch (error) {
      setFormError(error.message);
    } finally {
      elements.saveHostButton.disabled = false;
      elements.saveHostButton.textContent = t("hostDialog.save");
    }
  }

  async function deleteHost(host) {
    const confirmed = window.confirm(t("hosts.confirmDelete", { name: host.name }));
    if (!confirmed) return;

    try {
      const result = await api(`/api/proxy-hosts/${host.id}`, { method: "DELETE" });
      await Promise.all([loadHosts(), loadNginxStatus()]);
      showToast(
        result.warning || t("hosts.deleted"),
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
    elements.nginxStatus.textContent = t("nginx.status.loading");
    setNginxStatusDetail("");

    try {
      const payload = await api("/api/nginx/status");
      const status = payload.status || {};
      setNginxStatusDetail(status.lastError || "");
      if (!status.managed) {
        elements.nginxStatus.className = "status status--warning";
        elements.nginxStatus.textContent = t("nginx.status.disabled");
        elements.reloadNginxButton.disabled = true;
        return;
      }
      if (!status.binaryAvailable) {
        elements.nginxStatus.className = "status status--danger";
        elements.nginxStatus.textContent = t("nginx.status.notFound");
        elements.reloadNginxButton.disabled = true;
      } else if (!status.includeVerified) {
        elements.nginxStatus.className = "status status--danger";
        elements.nginxStatus.textContent = t("nginx.status.includeNotVerified");
        elements.reloadNginxButton.disabled = false;
      } else if (status.ready) {
        elements.nginxStatus.className = "status status--success";
        elements.nginxStatus.textContent = t("nginx.status.ready");
        elements.reloadNginxButton.disabled = false;
      } else {
        elements.nginxStatus.className = "status status--warning";
        elements.nginxStatus.textContent = t("nginx.status.warning");
        elements.reloadNginxButton.disabled = false;
      }
    } catch (error) {
      elements.nginxStatus.className = "status status--danger";
      elements.nginxStatus.textContent = t("nginx.status.failed");
      setNginxStatusDetail(error.message || "");
      elements.reloadNginxButton.disabled = true;
    }
  }

  async function reloadNginx() {
    elements.reloadNginxButton.disabled = true;
    try {
      const payload = await api("/api/nginx/reload", { method: "POST", body: "{}" });
      showToast(payload.warning || t("nginx.reloaded"), payload.warning ? "error" : "success");
      await loadNginxStatus();
    } catch (error) {
      showToast(error.message, "error");
    } finally {
      await loadNginxStatus();
    }
  }

  function dashboardFormatBytes(value) {
    const bytes = Number(value) || 0;
    if (bytes <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let amount = bytes;
    let unit = 0;
    while (amount >= 1024 && unit < units.length - 1) {
      amount /= 1024;
      unit += 1;
    }
    return `${unit === 0 || amount >= 100 ? Math.round(amount) : amount.toFixed(1)} ${units[unit]}`;
  }

  function dashboardUptime(seconds) {
    const total = Math.max(0, Math.floor(Number(seconds) || 0));
    if (total <= 0) return "—";
    const days = Math.floor(total / 86400);
    const hours = Math.floor((total % 86400) / 3600);
    const minutes = Math.floor((total % 3600) / 60);
    if (days > 0) return t("dashboard.uptimeDays", { days, hours });
    if (hours > 0) return t("dashboard.uptimeHours", { hours, minutes });
    return t("dashboard.uptimeMinutes", { minutes });
  }

  function dashboardPercent(used, total) {
    const denominator = Number(total) || 0;
    if (denominator <= 0) return 0;
    return Math.max(0, Math.min(100, ((Number(used) || 0) / denominator) * 100));
  }

  function dashboardResource(label, value, detail, percent) {
    const row = document.createElement("div");
    row.className = "resource-row";
    const head = document.createElement("div");
    head.className = "resource-row__head";
    const name = document.createElement("span");
    name.textContent = label;
    const amount = document.createElement("strong");
    amount.textContent = value;
    head.append(name, amount);
    const bar = document.createElement("div");
    bar.className = "resource-bar";
    const fill = document.createElement("span");
    const clamped = Math.max(0, Math.min(100, Number(percent) || 0));
    if (clamped >= 90) fill.className = "resource-bar__fill resource-bar__fill--danger";
    else if (clamped >= 80) fill.className = "resource-bar__fill resource-bar__fill--warning";
    else fill.className = "resource-bar__fill";
    fill.style.width = `${clamped}%`;
    bar.appendChild(fill);
    const note = document.createElement("small");
    note.textContent = detail || "—";
    row.append(head, bar, note);
    return row;
  }

  function dashboardStatusPill(status) {
    const pill = document.createElement("span");
    const normalized = status || "disabled";
    const tone = normalized === "ok" ? "success"
      : normalized === "error" ? "danger"
        : normalized === "warning" ? "warning"
          : "loading";
    pill.className = `status status--${tone}`;
    const key = `dashboard.state.${normalized}`;
    pill.textContent = t(key);
    return pill;
  }

  function dashboardFirewallMode(mode) {
    const key = `dashboard.firewall.${mode || "unknown"}`;
    return t(key);
  }

  function dashboardAlertTitle(alert) {
    switch (alert.code) {
      case "cert_error": return t("dashboard.alert.certError", { name: alert.name || "" });
      case "cert_expired": return t("dashboard.alert.certExpired", { name: alert.name || "" });
      case "cert_expiring": return t("dashboard.alert.certExpiring", { name: alert.name || "", days: alert.detail || "0" });
      case "wan_down": return t("dashboard.alert.wanDown");
      case "firewall_pending": return t("dashboard.alert.firewallPending");
      case "nginx_not_ready": return t("dashboard.alert.nginxNotReady");
      case "headscale_disconnected": return t("dashboard.alert.headscaleDisconnected");
      case "tailscale_disconnected": return t("dashboard.alert.tailscaleDisconnected");
      case "node_error": return t("dashboard.alert.nodeError", { name: alert.name || "" });
      case "node_offline": return t("dashboard.alert.nodeOffline", { name: alert.name || "" });
      default: return alert.code || "";
    }
  }

  function dashboardServiceMeta(service, summary) {
    switch (service.id) {
      case "nginx":
        return summary.nginxReady ? t("dashboard.serviceMeta.nginxReady") : t("dashboard.serviceMeta.nginxPending");
      case "wan":
        if (!summary.wanEnabled) return t("dashboard.disabled");
        if (!summary.wanConnected) return t("dashboard.down");
        return `${summary.wanInterface || "WAN"} · ${summary.wanAddress || "—"} · ${dashboardUptime(summary.wanUptimeSeconds)}`;
      case "firewall":
        if (summary.firewallPending) return t("dashboard.alert.firewallPending");
        return t("dashboard.serviceMeta.firewall", {
          mode: dashboardFirewallMode(summary.firewallMode),
          networks: (summary.firewallAllowedNetworks || []).length,
        });
      case "wireguard":
        if (!summary.wireguardEnabled) return t("dashboard.disabled");
        return t("dashboard.serviceMeta.wireguard", {
          connected: summary.wireguardConnected || 0,
          peers: summary.wireguardPeers || 0,
        });
      case "tailscale":
        if (!summary.tailscaleInstalled) return t("dashboard.disabled");
        if (!summary.tailscaleConnected) return t("dashboard.disconnected");
        return (summary.tailscaleIps || [])[0] || t("dashboard.connected");
      case "headscale":
        if (!summary.headscaleConfigured) return t("dashboard.disabled");
        if (!summary.headscaleConnected) return t("dashboard.disconnected");
        return t("dashboard.serviceMeta.headscale", {
          online: summary.headscaleOnline || 0,
          nodes: summary.headscaleNodes || 0,
          users: summary.headscaleUsers || 0,
          version: summary.headscaleVersion || "—",
        });
      default:
        return service.value || "—";
    }
  }

  function dashboardNodeCard(node) {
    const card = document.createElement("article");
    card.className = `node-card${node.online ? "" : " node-card--offline"}`;
    const head = document.createElement("div");
    head.className = "node-card__head";
    const identity = document.createElement("div");
    const name = document.createElement("h4");
    name.textContent = node.name || `#${node.id}`;
    const url = document.createElement("small");
    url.className = "muted";
    url.textContent = node.url || "";
    identity.append(name, url);
    const pill = document.createElement("span");
    pill.className = `status status--${node.online ? "success" : "danger"}`;
    pill.textContent = t(node.online ? "dashboard.online" : "dashboard.offline");
    head.append(identity, pill);
    card.appendChild(head);

    const metrics = node.metrics;
    if (metrics) {
      const meta = document.createElement("p");
      meta.className = "node-card__meta muted";
      const metaParts = [];
      if (metrics.os) metaParts.push(metrics.os);
      if (metrics.kernel) metaParts.push(metrics.kernel);
      metaParts.push(t("dashboard.uptimeValue", { value: dashboardUptime(metrics.uptimeSeconds) }));
      meta.textContent = metaParts.join(" · ");
      card.appendChild(meta);

      const resources = document.createElement("div");
      resources.className = "resource-list";
      const cpuPct = metrics.cpuCount > 0 ? (Number(metrics.load1) || 0) / metrics.cpuCount * 100 : 0;
      resources.appendChild(dashboardResource(
        t("dashboard.cpu"),
        `${Number(metrics.load1 || 0).toFixed(2)} / ${metrics.cpuCount || 0} vCPU`,
        t("dashboard.loadAvg", {
          load1: Number(metrics.load1 || 0).toFixed(2),
          load5: Number(metrics.load5 || 0).toFixed(2),
          load15: Number(metrics.load15 || 0).toFixed(2),
        }),
        cpuPct,
      ));
      resources.appendChild(dashboardResource(
        t("dashboard.memory"),
        `${dashboardFormatBytes(metrics.memoryUsedBytes)} / ${dashboardFormatBytes(metrics.memoryTotalBytes)}`,
        `${Math.round(dashboardPercent(metrics.memoryUsedBytes, metrics.memoryTotalBytes))}%`,
        dashboardPercent(metrics.memoryUsedBytes, metrics.memoryTotalBytes),
      ));
      resources.appendChild(dashboardResource(
        t("dashboard.disk"),
        `${dashboardFormatBytes(metrics.diskUsedBytes)} / ${dashboardFormatBytes(metrics.diskTotalBytes)}`,
        `${Math.round(dashboardPercent(metrics.diskUsedBytes, metrics.diskTotalBytes))}%`,
        dashboardPercent(metrics.diskUsedBytes, metrics.diskTotalBytes),
      ));
      card.appendChild(resources);

      const chips = document.createElement("div");
      chips.className = "node-card__chips";
      const addChip = (text, tone = "") => {
        const chip = document.createElement("span");
        chip.className = `node-chip${tone ? ` node-chip--${tone}` : ""}`;
        chip.textContent = text;
        chips.appendChild(chip);
      };
      addChip(`nginx: ${metrics.nginxActive ? t("dashboard.on") : t("dashboard.off")}`, metrics.nginxActive ? "ok" : "bad");
      addChip(`agent: ${metrics.nodeActive ? t("dashboard.on") : t("dashboard.off")}`, metrics.nodeActive ? "ok" : "bad");
      if (metrics.tailscaleIP) addChip(`tailscale: ${metrics.tailscaleIP}`);
      if (metrics.dockerContainers > 0) addChip(`docker: ${metrics.dockerContainers}`);
      if (node.version) addChip(node.version);
      card.appendChild(chips);
    } else {
      const warning = document.createElement("p");
      warning.className = "node-card__warning";
      warning.textContent = node.metricsError
        || node.lastError
        || t(node.sshConfigured ? "dashboard.nodeMetricsUnavailable" : "dashboard.nodeSshMissing");
      card.appendChild(warning);
    }

    const footerParts = [];
    if (node.sshConfigured) footerParts.push(t("dashboard.sshManaged"));
    if (node.version) footerParts.push(node.version);
    if (node.lastSeenAt) footerParts.push(t("dashboard.lastSeen", { time: formatHsTime(node.lastSeenAt) }));
    if (footerParts.length > 0) {
      const footer = document.createElement("small");
      footer.className = "node-card__footer muted";
      footer.textContent = footerParts.join(" · ");
      card.appendChild(footer);
    }
    return card;
  }

  function renderDashboard() {
    const data = state.dashboard;
    if (!data) return;
    const summary = data.summary || {};
    const hub = data.hub || {};
    const alerts = Array.isArray(data.alerts) ? data.alerts : [];
    const stamp = data.generatedAt ? new Date(data.generatedAt).toLocaleTimeString(
      state.locale === "tr" ? "tr-TR" : "en-US",
      { hour: "2-digit", minute: "2-digit", second: "2-digit" },
    ) : "—";
    elements.dashboardUpdated.textContent = t("dashboard.updated", { time: stamp });

    elements.dashboardAlerts.replaceChildren();
    if (alerts.length === 0) {
      elements.dashboardAlerts.hidden = true;
    } else {
      elements.dashboardAlerts.hidden = false;
      for (const alert of alerts) {
        const item = document.createElement("button");
        item.type = "button";
        item.className = `dashboard-alert dashboard-alert--${alert.severity || "warning"}`;
        const title = document.createElement("strong");
        title.textContent = dashboardAlertTitle(alert);
        const detail = document.createElement("span");
        detail.textContent = alert.detail || "";
        item.append(title);
        if (alert.detail) item.appendChild(detail);
        if (alert.section) {
          item.addEventListener("click", () => showSection(alert.section));
        }
        elements.dashboardAlerts.appendChild(item);
      }
    }

    elements.dashboardStats.replaceChildren();
    const addStat = (label, value, meta, section, tone = "") => {
      const card = document.createElement("button");
      card.type = "button";
      card.className = `stat-card${tone ? ` stat-card--${tone}` : ""}`;
      const labelEl = document.createElement("span");
      labelEl.className = "stat-card__label";
      labelEl.textContent = label;
      const valueEl = document.createElement("strong");
      valueEl.className = "stat-card__value";
      valueEl.textContent = value;
      const metaEl = document.createElement("span");
      metaEl.className = "stat-card__meta";
      metaEl.textContent = meta;
      card.append(labelEl, valueEl, metaEl);
      card.addEventListener("click", () => showSection(section));
      elements.dashboardStats.appendChild(card);
    };
    addStat(
      t("dashboard.statHosts"),
      String(summary.proxyHosts ?? 0),
      t("dashboard.statHostsMeta", {
        active: summary.activeProxyHosts ?? 0,
        edge: summary.edgeProxyHosts ?? 0,
      }),
      "hosts",
    );
    addStat(
      t("dashboard.statCertificates"),
      String(summary.certificates ?? 0),
      t("dashboard.statCertificatesMeta", {
        ready: summary.certificatesReady ?? 0,
        expiring: summary.certificatesExpiring ?? 0,
      }),
      "certificates",
      (summary.certificatesError || 0) > 0 ? "danger" : ((summary.certificatesExpiring || 0) > 0 ? "warning" : ""),
    );
    addStat(
      t("dashboard.statNodes"),
      `${summary.edgeNodesOnline ?? 0}/${summary.edgeNodes ?? 0}`,
      t("dashboard.statNodesMeta"),
      "hosts",
      (summary.edgeNodes || 0) > 0 && (summary.edgeNodesOnline || 0) < summary.edgeNodes ? "warning" : "",
    );
    addStat(
      t("dashboard.statMesh"),
      summary.headscaleConnected ? `${summary.headscaleOnline ?? 0}/${summary.headscaleNodes ?? 0}` : "—",
      summary.headscaleConnected
        ? t("dashboard.statMeshMeta", { users: summary.headscaleUsers ?? 0 })
        : t("dashboard.disconnected"),
      "headscale",
      summary.headscaleConnected ? "" : "warning",
    );
    addStat(
      t("dashboard.statWan"),
      summary.wanConnected ? (summary.wanInterface || "WAN") : (summary.wanEnabled ? t("dashboard.down") : "—"),
      summary.wanConnected
        ? `${summary.wanAddress || "—"} · ${dashboardUptime(summary.wanUptimeSeconds)}`
        : (summary.wanEnabled ? t("dashboard.statWanMetaDown") : t("dashboard.disabled")),
      "wan",
      summary.wanEnabled && !summary.wanConnected ? "danger" : "",
    );
    addStat(
      t("dashboard.statFirewall"),
      dashboardFirewallMode(summary.firewallMode),
      summary.firewallPending
        ? t("dashboard.alert.firewallPending")
        : t("dashboard.statFirewallMeta", {
          networks: (summary.firewallAllowedNetworks || []).length,
          interfaces: (summary.firewallAllowedInterfaces || []).length,
        }),
      "firewall",
      summary.firewallPending ? "danger" : "",
    );

    elements.dashboardHubHostname.textContent = hub.hostname || "—";
    const hasError = alerts.some((alert) => alert.severity === "error");
    elements.dashboardHubBadge.className = `status status--${hasError ? "danger" : "success"}`;
    elements.dashboardHubBadge.textContent = t(hasError ? "dashboard.hubAttention" : "dashboard.hubHealthy");
    const metaParts = [];
    if (hub.os) metaParts.push(hub.os);
    if (hub.kernel) metaParts.push(`Linux ${hub.kernel}`);
    if (hub.arch) metaParts.push(hub.arch);
    metaParts.push(t("dashboard.uptimeValue", { value: dashboardUptime(hub.uptimeSeconds) }));
    elements.dashboardHubMeta.textContent = metaParts.join(" · ");

    elements.dashboardHubResources.replaceChildren();
    const cpuPercent = hub.cpuCount > 0 ? (Number(hub.load1) || 0) / hub.cpuCount * 100 : 0;
    elements.dashboardHubResources.append(
      dashboardResource(
        t("dashboard.cpu"),
        `${Number(hub.load1 || 0).toFixed(2)} / ${hub.cpuCount || 0} vCPU`,
        t("dashboard.loadAvg", {
          load1: Number(hub.load1 || 0).toFixed(2),
          load5: Number(hub.load5 || 0).toFixed(2),
          load15: Number(hub.load15 || 0).toFixed(2),
        }),
        cpuPercent,
      ),
      dashboardResource(
        t("dashboard.memory"),
        `${dashboardFormatBytes(hub.memoryUsedBytes)} / ${dashboardFormatBytes(hub.memoryTotalBytes)}`,
        `${Math.round(dashboardPercent(hub.memoryUsedBytes, hub.memoryTotalBytes))}%`,
        dashboardPercent(hub.memoryUsedBytes, hub.memoryTotalBytes),
      ),
      dashboardResource(
        t("dashboard.disk"),
        `${dashboardFormatBytes(hub.diskUsedBytes)} / ${dashboardFormatBytes(hub.diskTotalBytes)}`,
        `${Math.round(dashboardPercent(hub.diskUsedBytes, hub.diskTotalBytes))}%`,
        dashboardPercent(hub.diskUsedBytes, hub.diskTotalBytes),
      ),
    );

    elements.dashboardServices.replaceChildren();
    const services = Array.isArray(data.services) ? data.services : [];
    const serviceIcons = { nginx: "◆", wan: "⇄", firewall: "⛨", wireguard: "⛓", tailscale: "✦", headscale: "❖" };
    if (services.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = t("dashboard.noServices");
      elements.dashboardServices.appendChild(empty);
    } else {
      for (const service of services) {
        const card = document.createElement("button");
        card.type = "button";
        card.className = `service-card service-card--${service.status || "disabled"}`;
        if (service.detail) card.title = service.detail;
        const top = document.createElement("div");
        top.className = "service-card__top";
        const icon = document.createElement("span");
        icon.className = "service-card__icon";
        icon.setAttribute("aria-hidden", "true");
        icon.textContent = serviceIcons[service.id] || "●";
        const name = document.createElement("strong");
        name.textContent = t(`dashboard.service.${service.id}`);
        top.append(icon, name, dashboardStatusPill(service.status));
        const meta = document.createElement("span");
        meta.className = "service-card__meta";
        const metaText = dashboardServiceMeta(service, summary);
        meta.textContent = service.status === "error" && service.detail ? service.detail : metaText;
        card.append(top, meta);
        if (service.section) card.addEventListener("click", () => showSection(service.section));
        elements.dashboardServices.appendChild(card);
      }
    }

    elements.dashboardNodes.replaceChildren();
    const nodes = Array.isArray(data.nodes) ? data.nodes : [];
    if (nodes.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted dashboard-empty";
      empty.textContent = t("dashboard.noNodes");
      elements.dashboardNodes.appendChild(empty);
    } else {
      for (const node of nodes) elements.dashboardNodes.appendChild(dashboardNodeCard(node));
    }

    elements.dashboardCertificates.replaceChildren();
    const certs = Array.isArray(data.certificates) ? data.certificates : [];
    if (certs.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted dashboard-empty";
      empty.textContent = t("dashboard.noCertificates");
      elements.dashboardCertificates.appendChild(empty);
    } else {
      for (const cert of certs) {
        const row = document.createElement("div");
        row.className = "cert-row";
        const identity = document.createElement("div");
        identity.className = "cert-row__identity";
        const name = document.createElement("strong");
        name.textContent = cert.name || `#${cert.id}`;
        const detail = document.createElement("small");
        detail.className = "muted";
        detail.textContent = `${(cert.domains || []).join(", ") || "—"} · ${cert.provider || "—"} · ${t(`certs.status${cert.status === "issued" ? "Ready" : cert.status === "error" ? "Error" : "Pending"}`)}`;
        identity.append(name, detail);
        const right = document.createElement("div");
        right.className = "cert-row__right";
        const badge = document.createElement("span");
        const days = cert.daysLeft;
        let tone = "success";
        let text = t("certs.notIssuedYet");
        if (days !== null && days !== undefined) {
          if (days < 0) { tone = "danger"; text = t("dashboard.certExpired"); }
          else if (days <= 14) { tone = "danger"; text = t("certs.expiryDays", { days }); }
          else if (days <= 30) { tone = "warning"; text = t("certs.expiryDays", { days }); }
          else { text = t("certs.expiryDays", { days }); }
        }
        if (cert.status === "error") tone = "danger";
        badge.className = `cert-days cert-days--${tone}`;
        badge.textContent = text;
        right.appendChild(badge);
        if (cert.notAfter) {
          const date = document.createElement("small");
          date.className = "muted";
          date.textContent = formatHsTime(cert.notAfter);
          right.appendChild(date);
        }
        row.append(identity, right);
        elements.dashboardCertificates.appendChild(row);
      }
    }
    populateDashboardHistoryTargets(data);
    if (state.dashboardHistory) renderDashboardHistory();
  }

  function populateDashboardHistoryTargets(data) {
    if (!elements.dashboardHistoryTarget) return;
    const options = [{
      value: "hub",
      label: t("dashboard.historyHubOption", { name: data.hub?.hostname || "hub" }),
    }];
    for (const node of (data.nodes || [])) {
      options.push({ value: String(node.id), label: node.name || `#${node.id}` });
    }
    const previous = state.dashboardHistoryTarget || "hub";
    elements.dashboardHistoryTarget.replaceChildren();
    for (const item of options) {
      const option = document.createElement("option");
      option.value = item.value;
      option.textContent = item.label;
      elements.dashboardHistoryTarget.appendChild(option);
    }
    state.dashboardHistoryTarget = options.some((item) => item.value === previous) ? previous : "hub";
    elements.dashboardHistoryTarget.value = state.dashboardHistoryTarget;
    syncDashboardHistoryRanges();
  }

  function syncDashboardHistoryRanges() {
    if (!elements.dashboardHistoryRanges) return;
    for (const button of elements.dashboardHistoryRanges.querySelectorAll("button[data-hours]")) {
      button.classList.toggle("active", Number(button.dataset.hours) === Number(state.dashboardHistoryHours));
    }
  }

  function dashboardHistorySvgElement(tag, attrs = {}) {
    const element = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [name, value] of Object.entries(attrs)) {
      element.setAttribute(name, String(value));
    }
    return element;
  }

  function dashboardHistoryAxisLabel(value, hours) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "—";
    const locale = state.locale === "tr" ? "tr-TR" : "en-US";
    if (hours <= 24) {
      return date.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" });
    }
    return date.toLocaleDateString(locale, { day: "2-digit", month: "short" });
  }

  function renderDashboardHistory() {
    if (!elements.dashboardHistoryChart) return;
    elements.dashboardHistoryChart.replaceChildren();
    const data = state.dashboardHistory;
    if (!data) return;
    const points = Array.isArray(data.points) ? data.points : [];
    if (points.length === 0) {
      elements.dashboardHistoryMeta.textContent = "";
      const empty = document.createElement("p");
      empty.className = "muted dashboard-empty";
      empty.textContent = t("dashboard.historyEmpty");
      elements.dashboardHistoryChart.appendChild(empty);
      return;
    }
    const hours = Number(data.hours) || 24;
    const last = points[points.length - 1];
    elements.dashboardHistoryMeta.textContent = `${t("dashboard.historyMeta", { count: points.length })} · ${t("dashboard.historyLatest", {
      cpu: Number(last.cpuPercent || 0).toFixed(1),
      memory: Number(last.memoryPercent || 0).toFixed(1),
      disk: Number(last.diskPercent || 0).toFixed(1),
    })}`;

    const width = 760;
    const height = 220;
    const left = 42;
    const right = 16;
    const top = 14;
    const bottom = 28;
    const plotWidth = width - left - right;
    const plotHeight = height - top - bottom;
    const end = new Date(data.generatedAt || last.time).getTime();
    const start = end - hours * 3600 * 1000;
    const xFor = (time) => {
      const stamp = new Date(time).getTime();
      if (!Number.isFinite(stamp) || end <= start) return left + plotWidth;
      const ratio = Math.max(0, Math.min(1, (stamp - start) / (end - start)));
      return left + ratio * plotWidth;
    };
    const yFor = (percent) => top + plotHeight - (Math.max(0, Math.min(100, Number(percent) || 0)) / 100) * plotHeight;

    const svg = dashboardHistorySvgElement("svg", {
      viewBox: `0 0 ${width} ${height}`,
      role: "img",
      "aria-label": t("dashboard.historyChartAria", { name: data.name || "", hours }),
    });
    for (let value = 0; value <= 100; value += 25) {
      const y = yFor(value);
      svg.appendChild(dashboardHistorySvgElement("line", {
        x1: left, x2: width - right, y1: y, y2: y, class: "history-grid",
      }));
      const label = dashboardHistorySvgElement("text", {
        x: left - 7, y: y + 4, "text-anchor": "end", class: "history-axis-label",
      });
      label.textContent = `${value}%`;
      svg.appendChild(label);
    }
    const startLabel = dashboardHistorySvgElement("text", {
      x: left, y: height - 6, "text-anchor": "start", class: "history-axis-label",
    });
    startLabel.textContent = dashboardHistoryAxisLabel(start, hours);
    const endLabel = dashboardHistorySvgElement("text", {
      x: width - right, y: height - 6, "text-anchor": "end", class: "history-axis-label",
    });
    endLabel.textContent = dashboardHistoryAxisLabel(end, hours);
    svg.append(startLabel, endLabel);

    const series = [
      { key: "cpuPercent", className: "history-line--cpu", dotClass: "history-dot--cpu" },
      { key: "memoryPercent", className: "history-line--memory", dotClass: "history-dot--memory" },
      { key: "diskPercent", className: "history-line--disk", dotClass: "history-dot--disk" },
    ];
    for (const item of series) {
      const coordinates = points.map((point) => `${xFor(point.time).toFixed(1)},${yFor(point[item.key]).toFixed(1)}`);
      if (coordinates.length > 1) {
        svg.appendChild(dashboardHistorySvgElement("polyline", {
          points: coordinates.join(" "),
          class: `history-line ${item.className}`,
        }));
      }
      const lastX = xFor(last.time);
      const lastY = yFor(last[item.key]);
      svg.appendChild(dashboardHistorySvgElement("circle", {
        cx: lastX, cy: lastY, r: 3.2, class: `history-dot ${item.dotClass}`,
      }));
    }
    elements.dashboardHistoryChart.appendChild(svg);
  }

  async function loadDashboardHistory(options = {}) {
    const requestID = ++state.dashboardHistoryRequestID;
    const target = state.dashboardHistoryTarget || "hub";
    const hours = Number(state.dashboardHistoryHours) || 24;
    try {
      const params = new URLSearchParams({ target, hours: String(hours) });
      const payload = await api(`/api/dashboard/history?${params.toString()}`);
      if (requestID !== state.dashboardHistoryRequestID) return;
      state.dashboardHistory = payload;
      renderDashboardHistory();
    } catch (error) {
      if (requestID !== state.dashboardHistoryRequestID) return;
      if (error.status === 401) {
        showLogin();
        return;
      }
      if (!options.silent) showToast(error.message, "error");
    }
  }

  async function loadDashboard(options = {}) {
    if (state.dashboardLoading) return;
    state.dashboardLoading = true;
    elements.dashboardRefreshButton.disabled = true;
    try {
      const payload = options.refresh
        ? await api("/api/dashboard/refresh", { method: "POST", body: "{}" })
        : await api("/api/dashboard");
      state.dashboard = payload;
      renderDashboard();
      loadDashboardHistory({ silent: true });
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      if (!options.silent) showToast(error.message, "error");
    } finally {
      state.dashboardLoading = false;
      elements.dashboardRefreshButton.disabled = false;
    }
  }

  async function loadWireGuard() {
    try {
      const payload = await api("/api/wireguard/config");
      state.wireGuardConfig = payload.config || null;
      state.wireGuardSupported = Boolean(payload.platformSupported);
      elements.wgUnavailable.hidden = state.wireGuardSupported;
      elements.wgContent.hidden = !state.wireGuardSupported;
      if (!state.wireGuardSupported) return;
      fillWireGuardForm();
      const peersPayload = await api("/api/wireguard/peers");
      state.wireGuardPeers = Array.isArray(peersPayload.peers) ? peersPayload.peers : [];
      renderWireGuardPeers();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      if (error.status === 503) {
        elements.wgUnavailable.hidden = false;
        elements.wgContent.hidden = true;
        return;
      }
      showToast(error.message, "error");
    }
  }

  function fillWireGuardForm() {
    const cfg = state.wireGuardConfig || {};
    elements.wgEnabled.checked = Boolean(cfg.enabled);
    elements.wgInterfaceName.value = cfg.interfaceName || "";
    elements.wgListenPort.value = cfg.listenPort || "";
    elements.wgSubnet.value = cfg.subnetCidr || "";
    elements.wgMTU.value = cfg.mtu || "";
    elements.wgDNS.value = cfg.dns || "";
    elements.wgEndpoint.value = cfg.endpointHost || "";
    elements.wgAllowedNetworks.value = Array.isArray(cfg.allowedNetworks) ? cfg.allowedNetworks.join("\n") : "";
    elements.wgServerAddress.textContent = cfg.serverAddress || "—";
    elements.wgServerPublicKey.textContent = cfg.publicKey || "—";
    setWireGuardFormError("");
  }

  function setWireGuardFormError(message) {
    elements.wgFormError.textContent = message || "";
    elements.wgFormError.hidden = !message;
  }

  async function saveWireGuardConfig(event) {
    event.preventDefault();
    setWireGuardFormError("");
    const networks = elements.wgAllowedNetworks.value
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    const body = {
      enabled: elements.wgEnabled.checked,
      interfaceName: elements.wgInterfaceName.value.trim(),
      listenPort: Number.parseInt(elements.wgListenPort.value, 10) || 0,
      subnetCidr: elements.wgSubnet.value.trim(),
      mtu: Number.parseInt(elements.wgMTU.value, 10) || 0,
      dns: elements.wgDNS.value.trim(),
      endpointHost: elements.wgEndpoint.value.trim(),
      allowedNetworks: networks,
    };
    elements.wgSaveButton.disabled = true;
    try {
      const payload = await api("/api/wireguard/config", { method: "PUT", body: JSON.stringify(body) });
      state.wireGuardConfig = payload.config || null;
      fillWireGuardForm();
      showToast(t("wg.savedToast"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setWireGuardFormError(error.message);
    } finally {
      elements.wgSaveButton.disabled = false;
    }
  }

  function renderWireGuardPeers() {
    const peers = state.wireGuardPeers || [];
    elements.wgPeersBody.replaceChildren();
    elements.wgPeersEmpty.hidden = peers.length > 0;
    for (const peer of peers) {
      const row = document.createElement("tr");

      const nameCell = document.createElement("td");
      nameCell.textContent = peer.name;
      if (peer.note) {
        const note = document.createElement("div");
        note.className = "muted";
        note.textContent = peer.note;
        nameCell.appendChild(note);
      }
      row.appendChild(nameCell);

      const addressCell = document.createElement("td");
      addressCell.textContent = peer.address;
      row.appendChild(addressCell);

      const statusCell = document.createElement("td");
      const statusBadge = document.createElement("span");
      statusBadge.className = peer.enabled ? "status status--ok" : "status";
      statusBadge.textContent = peer.enabled ? t("wg.statusEnabled") : t("wg.statusDisabled");
      statusCell.appendChild(statusBadge);
      row.appendChild(statusCell);

      const handshakeCell = document.createElement("td");
      handshakeCell.textContent = peer.lastHandshake ? formatWireGuardTime(peer.lastHandshake) : "—";
      row.appendChild(handshakeCell);

      const transferCell = document.createElement("td");
      transferCell.textContent = `${formatWireGuardBytes(peer.rxBytes || 0)} ↓ / ${formatWireGuardBytes(peer.txBytes || 0)} ↑`;
      row.appendChild(transferCell);

      const actionsCell = document.createElement("td");
      actionsCell.className = "table-actions";
      const rotateButton = document.createElement("button");
      rotateButton.type = "button";
      rotateButton.className = "button button--secondary button--small";
      rotateButton.textContent = t("wg.rotate");
      rotateButton.addEventListener("click", () => rotateWireGuardPeer(peer));
      const deleteButton = document.createElement("button");
      deleteButton.type = "button";
      deleteButton.className = "button button--ghost button--small";
      deleteButton.textContent = t("wg.delete");
      deleteButton.addEventListener("click", () => deleteWireGuardPeer(peer));
      actionsCell.appendChild(rotateButton);
      actionsCell.appendChild(deleteButton);
      row.appendChild(actionsCell);

      elements.wgPeersBody.appendChild(row);
    }
  }

  function wireGuardEndpointMissing() {
    const endpoint = (state.wireGuardConfig && state.wireGuardConfig.endpointHost) || "";
    if (endpoint.trim()) return false;
    showToast(t("wg.endpointRequired"), "error");
    elements.wgEndpoint.focus();
    elements.wgEndpoint.scrollIntoView({ block: "center", behavior: "smooth" });
    return true;
  }

  async function createWireGuardPeer() {
    if (wireGuardEndpointMissing()) return;
    const name = window.prompt(t("wg.peerNamePrompt"), "");
    if (name === null) return;
    const trimmed = name.trim();
    if (!trimmed) {
      showToast(t("wg.peerNameRequired"), "error");
      return;
    }
    elements.wgAddPeerButton.disabled = true;
    try {
      const payload = await api("/api/wireguard/peers", { method: "POST", body: JSON.stringify({ name: trimmed }) });
      state.wireGuardPeers.push(payload.peer || { name: trimmed });
      renderWireGuardPeers();
      showWireGuardPeerConfig(payload.peer || { name: trimmed }, payload.clientConfig || "", payload.clientConfigQr || "");
      showToast(t("wg.peerCreatedToast"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
    } finally {
      elements.wgAddPeerButton.disabled = false;
    }
  }

  async function rotateWireGuardPeer(peer) {
    if (!window.confirm(t("wg.rotateConfirm", { name: peer.name }))) return;
    try {
      const payload = await api(`/api/wireguard/peers/${peer.id}/rotate`, { method: "POST", body: "" });
      const index = state.wireGuardPeers.findIndex((item) => item.id === peer.id);
      if (index >= 0 && payload.peer) state.wireGuardPeers[index] = payload.peer;
      renderWireGuardPeers();
      showWireGuardPeerConfig(payload.peer || peer, payload.clientConfig || "", payload.clientConfigQr || "");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
    }
  }

  async function deleteWireGuardPeer(peer) {
    if (!window.confirm(t("wg.deleteConfirm", { name: peer.name }))) return;
    try {
      await api(`/api/wireguard/peers/${peer.id}`, { method: "DELETE", body: "" });
      state.wireGuardPeers = state.wireGuardPeers.filter((item) => item.id !== peer.id);
      renderWireGuardPeers();
      showToast(t("wg.peerDeletedToast"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
    }
  }

  let activeWireGuardConfig = { text: "", name: "" };

  function showWireGuardPeerConfig(peer, clientConfig, qrDataUrl) {
    activeWireGuardConfig = { text: clientConfig, name: peer?.name || "peer" };
    elements.wgPeerConfigTitle.textContent = peer?.name || t("wg.peerConfigTitle");
    elements.wgPeerConfigText.value = clientConfig;
    if (qrDataUrl) {
      elements.wgPeerConfigQr.src = qrDataUrl;
      elements.wgPeerConfigQr.hidden = false;
    } else {
      elements.wgPeerConfigQr.hidden = true;
      elements.wgPeerConfigQr.removeAttribute("src");
    }
    elements.wgPeerConfigDialog.showModal();
  }

  function downloadWireGuardConfig() {
    if (!activeWireGuardConfig.text) return;
    const blob = new Blob([activeWireGuardConfig.text], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `quietgateway-${activeWireGuardConfig.name.replace(/[^a-zA-Z0-9_-]+/g, "-")}.conf`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  function closeWireGuardPeerConfig() {
    if (elements.wgPeerConfigDialog.open) elements.wgPeerConfigDialog.close();
    activeWireGuardConfig = { text: "", name: "" };
    elements.wgPeerConfigText.value = "";
    elements.wgPeerConfigQr.hidden = true;
    elements.wgPeerConfigQr.removeAttribute("src");
  }

  function formatWireGuardBytes(value) {
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let amount = Number(value) || 0;
    let unitIndex = 0;
    while (amount >= 1024 && unitIndex < units.length - 1) {
      amount /= 1024;
      unitIndex += 1;
    }
    return `${amount.toFixed(amount >= 10 || unitIndex === 0 ? 0 : 1)} ${units[unitIndex]}`;
  }

  function formatWireGuardTime(value) {
    const parsed = new Date(value);
    if (Number.isNaN(parsed.getTime())) return value;
    return parsed.toLocaleString(state.locale === "tr" ? "tr-TR" : "en-US");
  }

  async function loadFirewall() {
    try {
      const payload = await api("/api/firewall/status");
      state.firewallStatus = payload.status || null;
      renderFirewall();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      if (error.status === 503) {
        elements.fwUnavailable.hidden = false;
        elements.fwContent.hidden = true;
        return;
      }
      showToast(error.message, "error");
    }
  }

  function renderFirewall() {
    const status = state.firewallStatus;
    if (!status) return;
    elements.fwUnavailable.hidden = Boolean(status.platformSupported);
    elements.fwContent.hidden = !status.platformSupported;
    if (!status.platformSupported) return;

    const modeLabel = {
      local: t("fw.modeLocal"),
      vpn: t("fw.modeVpn"),
      public: t("fw.modePublic"),
    }[status.mode] || status.mode;
    elements.fwCurrentMode.textContent = modeLabel;
    elements.fwAccessSummary.textContent = t("fw.accessSummary", {
      tailscale: status.tailscaleTrusted ? t("fw.accessTailscaleOn") : t("fw.accessTailscaleOff"),
      wireguard: status.wireguardEnabled ? t("fw.accessWireGuardOn") : t("fw.accessWireGuardOff"),
    });
    elements.fwKnockConfigured.textContent = status.knockConfigured
      ? t("fw.knockYes")
      : t("fw.knockNo");

    elements.fwAllowNetworks.value = Array.isArray(status.allowedNetworks)
      ? status.allowedNetworks.join("\n")
      : "";
    elements.fwAllowInterfaces.value = Array.isArray(status.allowedInterfaces)
      ? status.allowedInterfaces.join(", ")
      : "";
    elements.fwNATInterface.value = status.natInterface || "";
    setFirewallFormError("");
    setFirewallAllowError("");

    const pending = Boolean(status.securePending) && status.pendingDeadline;
    elements.fwPendingNotice.hidden = !pending;
    elements.fwConfirmSecure.disabled = !pending;
    elements.fwModeVpn.disabled = status.mode === "vpn" && status.securePending;
    if (pending) {
      const deadline = new Date(status.pendingDeadline);
      elements.fwPendingDeadline.textContent = deadline.toLocaleString(
        state.locale === "tr" ? "tr-TR" : "en-US",
      );
    }
  }

  function setFirewallAllowError(message) {
    elements.fwAllowError.textContent = message || "";
    elements.fwAllowError.hidden = !message;
  }

  async function saveFirewallAllowances(event) {
    event.preventDefault();
    setFirewallAllowError("");
    const networks = elements.fwAllowNetworks.value
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    const interfaces = elements.fwAllowInterfaces.value
      .split(",")
      .map((value) => value.trim())
      .filter((value) => value.length > 0);
    elements.fwAllowSave.disabled = true;
    try {
      const payload = await api("/api/firewall/allowances", {
        method: "POST",
        body: JSON.stringify({
          allowedNetworks: networks,
          allowedInterfaces: interfaces,
          natInterface: elements.fwNATInterface.value.trim(),
        }),
      });
      state.firewallStatus = payload.status || null;
      renderFirewall();
      showToast(t("fw.allowSavedToast"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setFirewallAllowError(error.message);
    } finally {
      elements.fwAllowSave.disabled = false;
    }
  }

  function setFirewallFormError(message) {
    elements.fwFormError.textContent = message || "";
    elements.fwFormError.hidden = !message;
  }

  async function setFirewallMode(mode, confirmQuestion) {
    if (confirmQuestion && !window.confirm(confirmQuestion)) return;
    setFirewallFormError("");
    const buttons = [elements.fwModeLocal, elements.fwModeVpn, elements.fwModePublic];
    for (const button of buttons) button.disabled = true;
    try {
      const payload = await api("/api/firewall/mode", { method: "POST", body: JSON.stringify({ mode }) });
      state.firewallStatus = payload.status || null;
      renderFirewall();
      const notice = payload.notice;
      showToast(notice || t("fw.savedToast"), notice ? "info" : "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setFirewallFormError(error.message);
    } finally {
      for (const button of buttons) button.disabled = false;
      await loadFirewall();
    }
  }

  async function confirmSecureMode() {
    setFirewallFormError("");
    elements.fwConfirmSecure.disabled = true;
    try {
      const payload = await api("/api/firewall/secure/confirm", { method: "POST", body: "" });
      state.firewallStatus = payload.status || null;
      renderFirewall();
      showToast(t("fw.confirmedToast"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setFirewallFormError(error.message);
    } finally {
      elements.fwConfirmSecure.disabled = false;
    }
  }

  async function closeFirewallSSH() {
    if (!window.confirm(t("fw.closeSSHConfirm"))) return;
    elements.fwCloseSSH.disabled = true;
    try {
      await api("/api/firewall/close-ssh", { method: "POST", body: "" });
      showToast(t("fw.closeSSHToast"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
    } finally {
      elements.fwCloseSSH.disabled = false;
    }
  }

  async function loadWan() {
    try {
      const payload = await api("/api/wan/config");
      state.wanConfig = payload.config || null;
      state.wanStatus = payload.status || null;
      state.wanInterfaces = Array.isArray(payload.interfaces) ? payload.interfaces : [];
      renderWan();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      if (error.status === 503) {
        elements.wanUnavailable.hidden = false;
        elements.wanContent.hidden = true;
        return;
      }
      showToast(error.message, "error");
    }
  }

  function renderWan() {
    const cfg = state.wanConfig || {};
    const status = state.wanStatus || {};
    const supported = Boolean(status.platformSupported);
    elements.wanUnavailable.hidden = supported;
    elements.wanContent.hidden = !supported;
    if (!supported) return;

    elements.wanEnabled.checked = Boolean(cfg.enabled);
    renderWanInterfaces(cfg.ethernetInterface || "");
    elements.wanPPP.value = cfg.pppInterface || "";
    elements.wanUsername.value = cfg.username || "";
    elements.wanPassword.value = "";
    elements.wanMTU.value = cfg.mtu || 1492;
    elements.wanService.value = cfg.serviceName || "";
    elements.wanDefaultRoute.checked = cfg.defaultRoute !== false;

    elements.wanState.textContent = status.connected ? t("wan.stateConnected") : t("wan.stateDisconnected");
    elements.wanAddress.textContent = status.address || "—";
    elements.wanUptime.textContent = status.connected ? formatWanUptime(status.uptimeSeconds || 0) : "—";
    elements.wanPasswordState.textContent = status.passwordSet ? t("wan.passwordYes") : t("wan.passwordNo");
    setWanFormError("");
  }

  function renderWanInterfaces(selected) {
    const select = elements.wanEthernet;
    select.replaceChildren();
    const placeholder = document.createElement("option");
    placeholder.value = "";
    placeholder.textContent = "—";
    select.appendChild(placeholder);
    const seen = new Set([""]);
    for (const iface of state.wanInterfaces) {
      const option = document.createElement("option");
      option.value = iface.name;
      const parts = [iface.name, iface.up ? t("wan.ifaceUp") : t("wan.ifaceDown")];
      if (Array.isArray(iface.addresses) && iface.addresses.length > 0) {
        parts.push(iface.addresses.join(", "));
      }
      option.textContent = parts.join(" · ");
      select.appendChild(option);
      seen.add(iface.name);
    }
    if (selected && !seen.has(selected)) {
      const legacy = document.createElement("option");
      legacy.value = selected;
      legacy.textContent = selected;
      select.appendChild(legacy);
    }
    select.value = selected;
  }

  function formatWanUptime(seconds) {
    const total = Math.max(0, Math.floor(Number(seconds) || 0));
    const days = Math.floor(total / 86400);
    const hours = Math.floor((total % 86400) / 3600);
    const minutes = Math.floor((total % 3600) / 60);
    if (days > 0) return t("wan.durationDays", { days, hours });
    if (hours > 0) return t("wan.durationHours", { hours, minutes });
    return t("wan.durationMinutes", { minutes, seconds: total % 60 });
  }

  function setWanFormError(message) {
    elements.wanFormError.textContent = message || "";
    elements.wanFormError.hidden = !message;
  }

  async function saveWanConfig(event) {
    event.preventDefault();
    setWanFormError("");
    const body = {
      enabled: elements.wanEnabled.checked,
      ethernetInterface: elements.wanEthernet.value.trim(),
      pppInterface: elements.wanPPP.value.trim(),
      username: elements.wanUsername.value.trim(),
      password: elements.wanPassword.value,
      mtu: Number.parseInt(elements.wanMTU.value, 10) || 0,
      defaultRoute: elements.wanDefaultRoute.checked,
      serviceName: elements.wanService.value.trim(),
    };
    elements.wanSave.disabled = true;
    try {
      const payload = await api("/api/wan/config", { method: "PUT", body: JSON.stringify(body) });
      state.wanConfig = payload.config || null;
      state.wanStatus = payload.status || null;
      renderWan();
      showToast(t("wan.savedToast"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setWanFormError(error.message);
    } finally {
      elements.wanSave.disabled = false;
    }
  }

  async function wanConnect() {
    setWanFormError("");
    elements.wanUp.disabled = true;
    try {
      const payload = await api("/api/wan/up", { method: "POST", body: "" });
      state.wanStatus = payload.status || null;
      await loadWan();
      showToast(t("wan.connectedToast"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setWanFormError(error.message);
    } finally {
      elements.wanUp.disabled = false;
    }
  }

  async function wanDisconnect() {
    if (!window.confirm(t("wan.disconnectConfirm"))) return;
    setWanFormError("");
    elements.wanDown.disabled = true;
    try {
      const payload = await api("/api/wan/down", { method: "POST", body: "" });
      state.wanStatus = payload.status || null;
      await loadWan();
      showToast(t("wan.disconnectedToast"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setWanFormError(error.message);
    } finally {
      elements.wanDown.disabled = false;
    }
  }

  async function loadHeadscale() {
    try {
      const payload = await api("/api/headscale/status");
      state.headscaleStatus = payload.status || null;
      const status = state.headscaleStatus;
      if (!status || !status.configured) {
        state.headscaleOverview = null;
        state.headscaleNodes = [];
        state.headscaleUsers = [];
        state.headscalePolicy = null;
        state.meshStatus = null;
        renderHeadscale();
        return;
      }
      if (!status.connected) {
        state.headscaleOverview = null;
        state.headscaleNodes = [];
        state.headscaleUsers = [];
        state.headscalePolicy = null;
        state.meshStatus = null;
        renderHeadscale();
        return;
      }
      const [overviewPayload, nodesPayload, usersPayload, localPayload, policyPayload] = await Promise.all([
        api("/api/headscale/overview"),
        api("/api/headscale/nodes"),
        api("/api/headscale/users"),
        api("/api/headscale/local"),
        api("/api/headscale/policy"),
      ]);
      state.headscaleOverview = overviewPayload.overview || null;
      state.headscaleNodes = Array.isArray(nodesPayload.nodes) ? nodesPayload.nodes : [];
      state.headscaleUsers = Array.isArray(usersPayload.users) ? usersPayload.users : [];
      state.meshStatus = localPayload.status || null;
      state.headscalePolicy = policyPayload.policy || null;
      renderHeadscale();
      if (elements.edgeProvHeadscaleUser) populateEdgeProvHeadscaleUsers();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
    }
  }

  function formatHsTime(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return date.toLocaleString(state.locale === "tr" ? "tr-TR" : "en-US");
  }

  function openHeadscaleConfig() {
    state.headscaleConfigOpen = true;
    const config = (state.headscaleStatus && state.headscaleStatus.config) || {};
    elements.hsApiUrl.value = config.apiUrl || "";
    elements.hsLoginServer.value = config.loginServer || "";
    elements.hsApiKey.value = "";
    elements.hsClearApiKey.checked = false;
    setHsConfigError("");
    elements.hsConfigPanel.hidden = false;
    elements.hsConfigError.hidden = true;
  }

  function closeHeadscaleConfig() {
    state.headscaleConfigOpen = false;
    elements.hsConfigPanel.hidden = true;
    setHsConfigError("");
  }

  function setHsConfigError(message) {
    elements.hsConfigError.textContent = message || "";
    elements.hsConfigError.hidden = !message;
  }

  function setHsNodeError(message) {
    elements.hsNodeError.textContent = message || "";
    elements.hsNodeError.hidden = !message;
  }

  function setHsRegisterError(message) {
    elements.hsRegisterError.textContent = message || "";
    elements.hsRegisterError.hidden = !message;
  }

  function renderHeadscale() {
    const status = state.headscaleStatus;
    const configured = Boolean(status && status.configured);
    const connected = Boolean(status && status.connected);
    const config = (status && status.config) || {};
    if (!configured) {
      if (!state.headscaleConfigOpen) openHeadscaleConfig();
    }
    elements.hsConfigPanel.hidden = !state.headscaleConfigOpen;
    elements.hsRegisterButton.hidden = !connected;
    elements.hsPolicyToggleButton.hidden = !connected;
    elements.hsPolicyPanel.hidden = !connected || !state.headscalePolicyOpen;
    elements.hsDisconnected.hidden = !configured || connected || state.headscaleConfigOpen;
    elements.hsContent.hidden = !connected;
    if (configured && status && status.error) {
      elements.hsDisconnectedError.textContent = status.error;
    } else {
      elements.hsDisconnectedError.textContent = "";
    }
    elements.hsApiKeyHint.textContent = t(config.apiKeyConfigured ? "hs.apiKeyHelpKeep" : "hs.apiKeyHelpNew");
    if (!connected) return;

    const overview = state.headscaleOverview || {};
    const version = overview.version || (status && status.version) || {};
    elements.hsVersion.textContent = version.version
      ? `${version.version} (${(version.commit || "").slice(0, 8)})`
      : "—";
    elements.hsApiUrlSummary.textContent = config.apiUrl || "—";
    elements.hsUserCount.textContent = String(overview.userCount ?? state.headscaleUsers.length);
    elements.hsNodeCount.textContent = String(overview.nodeCount ?? state.headscaleNodes.length);
    elements.hsOnlineCount.textContent = `${overview.onlineNodes ?? 0} / ${overview.nodeCount ?? state.headscaleNodes.length}`;
    elements.hsLastSeen.textContent = overview.lastSeen
      ? `${overview.lastSeenNode || ""} · ${formatHsTime(overview.lastSeen)}`
      : "—";

    renderHeadscaleUsers();
    renderHeadscaleNodes();
    renderLocalMeshStatus();
    renderHeadscalePolicy();
  }

  function setHsPolicyError(message) {
    elements.hsPolicyError.textContent = message || "";
    elements.hsPolicyError.hidden = !message;
  }

  function splitHsList(value) {
    return String(value || "")
      .split(/[\n,;]+/)
      .map((part) => part.trim())
      .filter(Boolean);
  }

  function renderHeadscalePolicy() {
    if (!state.headscalePolicyOpen || !state.headscalePolicy) return;
    const policy = state.headscalePolicy;
    elements.hsPolicyMeta.textContent = policy.updatedAt
      ? t("hs.policyUpdated", { time: formatHsTime(policy.updatedAt) })
      : "";

    elements.hsGroupsList.replaceChildren();
    for (const group of policy.groups || []) {
      const row = document.createElement("div");
      row.className = "hs-policy-row";
      const name = document.createElement("strong");
      name.textContent = group.name;
      const value = document.createElement("span");
      value.className = "hs-policy-value";
      value.textContent = (group.members || []).join(", ") || "—";
      const edit = document.createElement("button");
      edit.type = "button";
      edit.className = "button button--ghost button--small";
      edit.textContent = t("hs.edit");
      edit.addEventListener("click", () => editPolicyGroup(group));
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "button button--ghost button--small";
      remove.textContent = t("hs.delete");
      remove.addEventListener("click", () => deletePolicyEntry("groups", group.name));
      row.append(name, value, edit, remove);
      elements.hsGroupsList.appendChild(row);
    }
    if ((policy.groups || []).length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = t("hs.noEntries");
      elements.hsGroupsList.appendChild(empty);
    }

    elements.hsTagsList.replaceChildren();
    for (const tag of policy.tags || []) {
      const row = document.createElement("div");
      row.className = "hs-policy-row";
      const name = document.createElement("strong");
      name.textContent = tag.name;
      const value = document.createElement("span");
      value.className = "hs-policy-value";
      value.textContent = (tag.owners || []).join(", ") || "—";
      const edit = document.createElement("button");
      edit.type = "button";
      edit.className = "button button--ghost button--small";
      edit.textContent = t("hs.edit");
      edit.addEventListener("click", () => editPolicyTag(tag));
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "button button--ghost button--small";
      remove.textContent = t("hs.delete");
      remove.addEventListener("click", () => deletePolicyEntry("tags", tag.name));
      row.append(name, value, edit, remove);
      elements.hsTagsList.appendChild(row);
    }
    if ((policy.tags || []).length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = t("hs.noEntries");
      elements.hsTagsList.appendChild(empty);
    }

    elements.hsRulesList.replaceChildren();
    (policy.rules || []).forEach((rule, index) => {
      const row = document.createElement("div");
      row.className = "hs-policy-row";
      const strong = document.createElement("strong");
      strong.textContent = rule.action || "accept";
      const value = document.createElement("span");
      value.className = "hs-policy-value";
      value.textContent = `${(rule.src || []).join(", ")} → ${(rule.dst || []).join(", ")}`;
      const edit = document.createElement("button");
      edit.type = "button";
      edit.className = "button button--ghost button--small";
      edit.textContent = t("hs.edit");
      edit.addEventListener("click", () => editPolicyRule(rule, index));
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "button button--ghost button--small";
      remove.textContent = t("hs.delete");
      remove.addEventListener("click", () => deletePolicyRule(index));
      row.append(strong, value, edit, remove);
      elements.hsRulesList.appendChild(row);
    });
    if ((policy.rules || []).length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = t("hs.noEntries");
      elements.hsRulesList.appendChild(empty);
    }
  }

  function applyPolicyPayload(payload) {
    if (payload && payload.policy) state.headscalePolicy = payload.policy;
    renderHeadscalePolicy();
  }

  async function mutatePolicyEntry(kind, body) {
    setHsPolicyError("");
    try {
      const payload = await api(`/api/headscale/policy/${kind}`, {
        method: "POST",
        body: JSON.stringify(body),
      });
      applyPolicyPayload(payload);
      showToast(t("hs.policySavedToast"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setHsPolicyError(error.message);
    }
  }

  async function createPolicyEntry(kind, nameInput, membersInput) {
    const name = nameInput.value.trim();
    if (!name) {
      setHsPolicyError(t("hs.policyNameRequired"));
      return;
    }
    await mutatePolicyEntry(kind, { op: "create", name, members: splitHsList(membersInput.value) });
    nameInput.value = "";
    membersInput.value = "";
  }

  async function editPolicyGroup(group) {
    const newName = window.prompt(t("hs.policyEditName", { name: group.name }), group.name);
    if (newName === null) return;
    const members = window.prompt(t("hs.policyEditMembers", { name: group.name }), (group.members || []).join(", "));
    if (members === null) return;
    await mutatePolicyEntry("groups", {
      op: "edit",
      name: group.name,
      newName: newName.trim(),
      members: splitHsList(members),
    });
  }

  async function editPolicyTag(tag) {
    const newName = window.prompt(t("hs.policyEditName", { name: tag.name }), tag.name);
    if (newName === null) return;
    const owners = window.prompt(t("hs.policyEditMembers", { name: tag.name }), (tag.owners || []).join(", "));
    if (owners === null) return;
    await mutatePolicyEntry("tags", {
      op: "edit",
      name: tag.name,
      newName: newName.trim(),
      members: splitHsList(owners),
    });
  }

  async function deletePolicyEntry(kind, name) {
    if (!window.confirm(t("hs.policyDeleteConfirm", { name }))) return;
    await mutatePolicyEntry(kind, { op: "delete", name });
  }

  async function editPolicyRule(rule, index) {
    const src = window.prompt(t("hs.ruleSrcPrompt"), (rule.src || []).join(", "));
    if (src === null) return;
    const dst = window.prompt(t("hs.ruleDstPrompt"), (rule.dst || []).join(", "));
    if (dst === null) return;
    setHsPolicyError("");
    try {
      const payload = await api("/api/headscale/policy/rules", {
        method: "POST",
        body: JSON.stringify({
          op: "edit",
          index,
          action: "accept",
          src: splitHsList(src),
          dst: splitHsList(dst),
        }),
      });
      applyPolicyPayload(payload);
      showToast(t("hs.policySavedToast"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setHsPolicyError(error.message);
    }
  }

  async function deletePolicyRule(index) {
    if (!window.confirm(t("hs.ruleDeleteConfirm"))) return;
    setHsPolicyError("");
    try {
      const payload = await api("/api/headscale/policy/rules", {
        method: "POST",
        body: JSON.stringify({ op: "delete", index }),
      });
      applyPolicyPayload(payload);
      showToast(t("hs.policySavedToast"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setHsPolicyError(error.message);
    }
  }

  async function createPolicyRule(event) {
    event.preventDefault();
    const src = splitHsList(elements.hsRuleSrc.value);
    const dst = splitHsList(elements.hsRuleDst.value);
    if (src.length === 0 || dst.length === 0) {
      setHsPolicyError(t("hs.ruleFieldsRequired"));
      return;
    }
    setHsPolicyError("");
    try {
      const payload = await api("/api/headscale/policy/rules", {
        method: "POST",
        body: JSON.stringify({ op: "create", action: "accept", src, dst }),
      });
      applyPolicyPayload(payload);
      elements.hsRuleSrc.value = "";
      elements.hsRuleDst.value = "";
      showToast(t("hs.policySavedToast"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setHsPolicyError(error.message);
    }
  }

  async function ensureSubnetRule(event) {
    event.preventDefault();
    const source = splitHsList(elements.hsSubnetRuleSource.value);
    const cidr = elements.hsSubnetRuleCidr.value.trim();
    if (source.length === 0 || !cidr) {
      setHsPolicyError(t("hs.ruleFieldsRequired"));
      return;
    }
    setHsPolicyError("");
    elements.hsSubnetRuleAdd.disabled = true;
    try {
      const payload = await api("/api/headscale/policy/subnet-rule", {
        method: "POST",
        body: JSON.stringify({ source, cidr }),
      });
      applyPolicyPayload(payload);
      showToast(payload.added ? t("hs.subnetRuleAddedToast") : t("hs.subnetRuleExistsToast"), "success");
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setHsPolicyError(error.message);
    } finally {
      elements.hsSubnetRuleAdd.disabled = false;
    }
  }

  function renderLocalMeshStatus() {
    const local = state.meshStatus;
    if (!local || !local.installed) {
      elements.hsLocalStatus.textContent = t("hs.localMissing");
      elements.hsAdvertiseButton.disabled = true;
      return;
    }
    elements.hsAdvertiseButton.disabled = false;
    const ips = Array.isArray(local.tailscaleIps) ? local.tailscaleIps.join(", ") : "";
    const routes = Array.isArray(local.advertisedRoutes) && local.advertisedRoutes.length > 0
      ? local.advertisedRoutes.join(", ")
      : "—";
    const stateLabel = local.connected ? t("hs.localConnected") : t("hs.localDisconnected");
    elements.hsLocalStatus.textContent = t("hs.localStatus", {
      hostname: local.hostname || "—",
      ips: ips || "—",
      state: stateLabel,
      routes,
    });
  }

  async function advertiseLocalRoutes() {
    const raw = elements.hsLabSubnet.value
      .split(/[\n,]+/)
      .map((value) => value.trim())
      .filter(Boolean);
    if (raw.length === 0) {
      showToast(t("hs.subnetRequired"), "error");
      return;
    }
    elements.hsAdvertiseButton.disabled = true;
    try {
      const payload = await api("/api/headscale/local/advertise", {
        method: "POST",
        body: JSON.stringify({ routes: raw }),
      });
      state.meshStatus = payload.mesh || state.meshStatus;
      if (payload.node) {
        const index = state.headscaleNodes.findIndex((node) => node.id === payload.node.id);
        if (index >= 0) state.headscaleNodes[index] = payload.node;
      }
      renderHeadscale();
      if (payload.node) {
        showToast(t("hs.advertisedToast", { routes: (payload.routes || raw).join(", ") }), "success");
      } else {
        showToast(t("hs.advertisedNoNodeToast"), "error");
      }
      await reloadHeadscale();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
    } finally {
      renderLocalMeshStatus();
    }
  }

  function renderHeadscaleUsers() {
    const users = state.headscaleUsers || [];
    elements.hsUsersList.replaceChildren();
    if (users.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = t("hs.noUsers");
      elements.hsUsersList.appendChild(empty);
      return;
    }
    for (const user of users) {
      const row = document.createElement("div");
      row.className = "hs-user-row";
      const name = document.createElement("strong");
      name.textContent = user.name;
      const created = document.createElement("small");
      created.textContent = formatHsTime(user.createdAt);
      const rename = document.createElement("button");
      rename.type = "button";
      rename.className = "button button--ghost button--small";
      rename.textContent = t("hs.rename");
      rename.addEventListener("click", () => renameHeadscaleUser(user));
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "button button--ghost button--small";
      remove.textContent = t("hs.delete");
      remove.addEventListener("click", () => deleteHeadscaleUser(user));
      row.append(name, created, rename, remove);
      elements.hsUsersList.appendChild(row);
    }
  }

  function renderHeadscaleNodes() {
    const nodes = state.headscaleNodes || [];
    elements.hsNodesBody.replaceChildren();
    elements.hsNodesEmpty.hidden = nodes.length > 0;
    for (const node of nodes) {
      const row = document.createElement("tr");
      const nameCell = document.createElement("td");
      const strong = document.createElement("strong");
      strong.textContent = node.givenName || node.name || node.id;
      nameCell.appendChild(strong);
      if (node.hostname && node.hostname !== strong.textContent) {
        const host = document.createElement("div");
        host.className = "muted";
        host.textContent = node.hostname;
        nameCell.appendChild(host);
      }
      const userCell = document.createElement("td");
      userCell.textContent = (node.user && node.user.name) || "—";
      const ipCell = document.createElement("td");
      ipCell.textContent = (node.ipAddresses || []).join(", ") || "—";
      const statusCell = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = `status ${node.online ? "status--success" : "status--loading"}`;
      badge.textContent = node.online ? t("hs.online") : t("hs.offline");
      statusCell.appendChild(badge);
      const seenCell = document.createElement("td");
      seenCell.textContent = node.online ? t("hs.online") : formatHsTime(node.lastSeen);
      const routesCell = document.createElement("td");
      const approved = node.approvedRoutes || [];
      if (approved.length === 0) {
        routesCell.textContent = "—";
      } else {
        for (const route of approved) {
          const tag = document.createElement("span");
          tag.className = "hs-route-tag hs-route-tag--approved";
          tag.textContent = route;
          routesCell.appendChild(tag);
        }
      }
      const actionsCell = document.createElement("td");
      const openButton = document.createElement("button");
      openButton.type = "button";
      openButton.className = "button button--secondary button--small";
      openButton.textContent = t("hs.inspect");
      openButton.addEventListener("click", () => openHeadscaleNode(node.id));
      actionsCell.appendChild(openButton);
      row.append(nameCell, userCell, ipCell, statusCell, seenCell, routesCell, actionsCell);
      elements.hsNodesBody.appendChild(row);
    }
  }

  async function saveHeadscaleConfig(event) {
    event.preventDefault();
    setHsConfigError("");
    elements.hsConfigSave.disabled = true;
    try {
      const payload = await api("/api/headscale/config", {
        method: "PUT",
        body: JSON.stringify({
          apiUrl: elements.hsApiUrl.value.trim(),
          loginServer: elements.hsLoginServer.value.trim(),
          apiKey: elements.hsApiKey.value.trim(),
          clearApiKey: elements.hsClearApiKey.checked,
        }),
      });
      state.headscaleStatus = payload.status || null;
      state.headscaleConfigOpen = false;
      elements.hsConfigPanel.hidden = true;
      showToast(t("hs.savedToast"), "success");
      await loadHeadscale();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setHsConfigError(error.message);
    } finally {
      elements.hsConfigSave.disabled = false;
    }
  }

  async function reloadHeadscale() {
    await loadHeadscale();
  }

  async function createHeadscaleUser(event) {
    event.preventDefault();
    const name = elements.hsUserName.value.trim();
    if (!name) {
      showToast(t("hs.userNameRequired"), "error");
      return;
    }
    elements.hsUserAdd.disabled = true;
    try {
      await api("/api/headscale/users", { method: "POST", body: JSON.stringify({ name }) });
      elements.hsUserName.value = "";
      showToast(t("hs.userCreatedToast", { name }), "success");
      await reloadHeadscale();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
    } finally {
      elements.hsUserAdd.disabled = false;
    }
  }

  async function renameHeadscaleUser(user) {
    const next = window.prompt(t("hs.renameUserPrompt", { name: user.name }), user.name);
    if (next === null) return;
    const trimmed = next.trim();
    if (!trimmed || trimmed === user.name) return;
    try {
      await api(`/api/headscale/users/${encodeURIComponent(user.name)}/rename`, {
        method: "POST",
        body: JSON.stringify({ name: trimmed }),
      });
      showToast(t("hs.userRenamedToast"), "success");
      await reloadHeadscale();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
    }
  }

  async function deleteHeadscaleUser(user) {
    if (!window.confirm(t("hs.deleteUserConfirm", { name: user.name }))) return;
    try {
      await api(`/api/headscale/users/${encodeURIComponent(user.name)}`, { method: "DELETE", body: "" });
      showToast(t("hs.userDeletedToast"), "success");
      await reloadHeadscale();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
    }
  }

  function populateHeadscaleNodeDialog(node) {
    state.headscaleEditingNode = node;
    elements.hsNodeDialogTitle.textContent = `${t("hs.nodeTitle")}: ${node.givenName || node.name || node.id}`;
    elements.hsNodeId.textContent = node.id || "—";
    elements.hsNodeUser.textContent = (node.user && node.user.name) || "—";
    elements.hsNodeAddresses.textContent = (node.ipAddresses || []).join(", ") || "—";
    elements.hsNodeLastSeen.textContent = node.online
      ? `${t("hs.online")} · ${formatHsTime(node.lastSeen)}`
      : formatHsTime(node.lastSeen);
    const keys = [
      node.machineKeyPrefix ? `mkey: ${node.machineKeyPrefix}` : "",
      node.nodeKeyPrefix ? `nodekey: ${node.nodeKeyPrefix}` : "",
      node.discoKeyPrefix ? `disco: ${node.discoKeyPrefix}` : "",
    ].filter(Boolean);
    elements.hsNodeKeys.textContent = keys.join(" · ") || "—";
    elements.hsNodeAvailableRoutes.textContent = (node.availableRoutes || []).join(", ") || "—";
    elements.hsNodeApprovedRoutes.textContent = (node.approvedRoutes || []).join(", ") || "—";
    elements.hsNodeName.value = node.givenName || node.name || "";
    const routeSet = new Set([...(node.approvedRoutes || []), ...(node.availableRoutes || [])]);
    elements.hsNodeRoutes.value = Array.from(routeSet).join("\n");
    setHsNodeError("");
  }

  async function openHeadscaleNode(id) {
    try {
      const payload = await api(`/api/headscale/nodes/${encodeURIComponent(id)}`);
      populateHeadscaleNodeDialog(payload.node);
      elements.hsNodeDialog.showModal();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      showToast(error.message, "error");
    }
  }

  function closeHeadscaleNode() {
    if (elements.hsNodeDialog.open) elements.hsNodeDialog.close();
    state.headscaleEditingNode = null;
  }

  async function renameHeadscaleNode(event) {
    event.preventDefault();
    const node = state.headscaleEditingNode;
    if (!node) return;
    const name = elements.hsNodeName.value.trim();
    if (!name) {
      setHsNodeError(t("hs.nodeNameRequired"));
      return;
    }
    setHsNodeError("");
    elements.hsNodeRenameButton.disabled = true;
    try {
      const payload = await api(`/api/headscale/nodes/${encodeURIComponent(node.id)}/rename`, {
        method: "POST",
        body: JSON.stringify({ name }),
      });
      populateHeadscaleNodeDialog(payload.node);
      showToast(t("hs.nodeRenamedToast"), "success");
      await reloadHeadscale();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setHsNodeError(error.message);
    } finally {
      elements.hsNodeRenameButton.disabled = false;
    }
  }

  async function saveHeadscaleRoutes(event) {
    event.preventDefault();
    const node = state.headscaleEditingNode;
    if (!node) return;
    const routes = elements.hsNodeRoutes.value
      .split(/[\n,]+/)
      .map((value) => value.trim())
      .filter(Boolean);
    setHsNodeError("");
    elements.hsNodeRoutesSave.disabled = true;
    try {
      const payload = await api(`/api/headscale/nodes/${encodeURIComponent(node.id)}/routes`, {
        method: "POST",
        body: JSON.stringify({ routes }),
      });
      populateHeadscaleNodeDialog(payload.node);
      showToast(t("hs.routesSavedToast"), "success");
      await reloadHeadscale();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setHsNodeError(error.message);
    } finally {
      elements.hsNodeRoutesSave.disabled = false;
    }
  }

  async function deleteHeadscaleNode() {
    const node = state.headscaleEditingNode;
    if (!node) return;
    const label = node.givenName || node.name || node.id;
    if (!window.confirm(t("hs.deleteNodeConfirm", { name: label }))) return;
    elements.hsNodeDeleteButton.disabled = true;
    try {
      await api(`/api/headscale/nodes/${encodeURIComponent(node.id)}`, { method: "DELETE", body: "" });
      closeHeadscaleNode();
      showToast(t("hs.nodeDeletedToast"), "success");
      await reloadHeadscale();
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setHsNodeError(error.message);
    } finally {
      elements.hsNodeDeleteButton.disabled = false;
    }
  }

  function openHeadscaleRegister() {
    const users = state.headscaleUsers || [];
    elements.hsRegisterUser.replaceChildren();
    for (const user of users) {
      const option = document.createElement("option");
      option.value = user.name;
      option.textContent = user.name;
      elements.hsRegisterUser.appendChild(option);
    }
    elements.hsRegisterExpiration.value = "24h";
    elements.hsRegisterReusable.checked = false;
    elements.hsRegisterEphemeral.checked = false;
    elements.hsRegisterRoutes.value = "";
    elements.hsRegisterForm.hidden = false;
    elements.hsRegisterResult.hidden = true;
    elements.hsRegisterCommand.value = "";
    elements.hsRegisterKey.value = "";
    setHsRegisterError("");
    elements.hsRegisterDialog.showModal();
  }

  function closeHeadscaleRegister() {
    if (elements.hsRegisterDialog.open) elements.hsRegisterDialog.close();
    elements.hsRegisterKey.value = "";
    elements.hsRegisterCommand.value = "";
    state.headscaleRegisterResult = null;
  }

  async function submitHeadscaleRegister(event) {
    event.preventDefault();
    setHsRegisterError("");
    const user = elements.hsRegisterUser.value;
    if (!user) {
      setHsRegisterError(t("hs.userRequired"));
      return;
    }
    elements.hsRegisterSubmit.disabled = true;
    try {
      const routes = elements.hsRegisterRoutes.value
        .split(/[\n,]+/)
        .map((value) => value.trim())
        .filter(Boolean);
      const payload = await api("/api/headscale/register", {
        method: "POST",
        body: JSON.stringify({
          user,
          reusable: elements.hsRegisterReusable.checked,
          ephemeral: elements.hsRegisterEphemeral.checked,
          expiration: elements.hsRegisterExpiration.value,
          routes,
        }),
      });
      state.headscaleRegisterResult = payload;
      elements.hsRegisterCommand.value = payload.command || "";
      elements.hsRegisterKey.value = payload.key || "";
      elements.hsRegisterForm.hidden = true;
      elements.hsRegisterResult.hidden = false;
    } catch (error) {
      if (error.status === 401) {
        showLogin();
        return;
      }
      setHsRegisterError(error.message);
    } finally {
      elements.hsRegisterSubmit.disabled = false;
    }
  }

  async function copyHeadscaleCommand() {
    const text = elements.hsRegisterCommand.value;
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      elements.hsRegisterCommand.select();
      document.execCommand("copy");
    }
    showToast(t("hs.copiedToast"), "success");
  }

  elements.loginLanguageSelect.addEventListener("change", (event) => changeLanguage(event.target.value));
  elements.languageSelect.addEventListener("change", (event) => changeLanguage(event.target.value));
  elements.loginThemeSelect.addEventListener("change", (event) => applyThemePreference(event.target.value));
  elements.themeSelect.addEventListener("change", (event) => applyThemePreference(event.target.value));
  elements.loginForm.addEventListener("submit", handleLogin);
  elements.logoutButton.addEventListener("click", handleLogout);
  elements.changePasswordButton.addEventListener("click", () => openPasswordDialog(false));
  elements.passwordForm.addEventListener("submit", savePassword);
  elements.cancelPasswordButton.addEventListener("click", closePasswordDialog);
  elements.navOverview.addEventListener("click", () => {
    showSection("overview");
    loadDashboard({ silent: Boolean(state.dashboard) });
  });
  elements.dashboardRefreshButton.addEventListener("click", () => loadDashboard({ refresh: true }));
  elements.dashboardEdgeNodesButton.addEventListener("click", openEdgeNodesDialog);
  elements.dashboardHistoryTarget.addEventListener("change", () => {
    state.dashboardHistoryTarget = elements.dashboardHistoryTarget.value || "hub";
    loadDashboardHistory();
  });
  elements.dashboardHistoryRanges.addEventListener("click", (event) => {
    const button = event.target.closest("button[data-hours]");
    if (!button) return;
    state.dashboardHistoryHours = Number(button.dataset.hours) || 24;
    syncDashboardHistoryRanges();
    loadDashboardHistory();
  });
  elements.navHosts.addEventListener("click", () => showSection("hosts"));
  elements.navCertificates.addEventListener("click", () => showSection("certificates"));
  elements.navAccessLists.addEventListener("click", () => showSection("accessLists"));
  elements.navWireGuard.addEventListener("click", () => showSection("wireguard"));
  elements.navFirewall.addEventListener("click", () => showSection("firewall"));
  elements.navWan.addEventListener("click", () => showSection("wan"));
  elements.navHeadscale.addEventListener("click", () => showSection("headscale"));
  elements.navSettings.addEventListener("click", () => showSection("settings"));
  elements.settingsForm.addEventListener("submit", saveSettings);
  elements.settingsClearCloudflareToken.addEventListener("change", syncSettingsClearToken);
  elements.settingsEdgeSshCopy.addEventListener("click", copySettingsEdgeSshCommand);
  elements.settingsEdgeSshRotate.addEventListener("click", rotateSettingsEdgeSshKey);
  elements.settingsSetupWizardButton.addEventListener("click", () => openSetupWizard({ reset: true }));
  elements.setupSkipButton.addEventListener("click", skipSetupWizard);
  elements.setupBackButton.addEventListener("click", () => setupGoToStep(Math.max(0, state.setupStep - 1)));
  elements.setupNextButton.addEventListener("click", setupNextStep);
  elements.setupApplyButton.addEventListener("click", applySetupWizard);
  elements.setupFinishButton.addEventListener("click", finishSetupWizard);
  elements.setupPreflightRefresh.addEventListener("click", () => loadSetupPreflight(false));
  elements.setupUseSuggested.addEventListener("click", () => applySetupSuggested(state.setupPreflight, true));
  elements.setupConfirmFirewall.addEventListener("click", confirmSetupFirewall);
  elements.setupProfile.addEventListener("change", () => {
    readSetupForm();
    updateSetupProfileHint();
  });
  elements.setupMeshPlan.addEventListener("change", () => {
    readSetupForm();
    renderSetupMeshFields();
  });
  elements.setupAdminAccess.addEventListener("change", () => {
    readSetupForm();
    renderSetupAccessNote();
  });
  elements.setupWizardDialog.addEventListener("cancel", (event) => {
    event.preventDefault();
  });
  elements.addAccessListButton.addEventListener("click", () => openAccessListDialog());
  elements.addFirstAccessListButton.addEventListener("click", () => openAccessListDialog());
  elements.addAccessListClientButton.addEventListener("click", () => addAccessListClientRow());
  elements.addAccessListUserButton.addEventListener("click", () => addAccessListUserRow());
  elements.accessListForm.addEventListener("submit", saveAccessList);
  elements.closeAccessListDialogButton.addEventListener("click", closeAccessListDialog);
  elements.cancelAccessListButton.addEventListener("click", closeAccessListDialog);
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
  elements.edgeNodesButton.addEventListener("click", openEdgeNodesDialog);
  elements.closeEdgeNodesDialogButton.addEventListener("click", closeEdgeNodesDialog);
  elements.edgeProvTest.addEventListener("click", testEdgeProvisionSSH);
  elements.edgeProvForm.addEventListener("submit", submitEdgeProvision);
  elements.edgeNodeForm.addEventListener("submit", createEdgeNode);
  elements.edgeNodeTokenCopy.addEventListener("click", copyEdgeNodeToken);
  elements.edgeNodeKeyCopy.addEventListener("click", copyEdgeNodeInstallCommand);
  elements.edgeNodesDialog.addEventListener("click", (event) => {
    if (event.target === elements.edgeNodesDialog) closeEdgeNodesDialog();
  });
  elements.edgeDeployForm.addEventListener("submit", submitEdgeDeploy);
  elements.closeEdgeDeployDialogButton.addEventListener("click", closeEdgeDeployDialog);
  elements.cancelEdgeDeployButton.addEventListener("click", closeEdgeDeployDialog);
  elements.edgeDeployDialog.addEventListener("click", (event) => {
    if (event.target === elements.edgeDeployDialog) closeEdgeDeployDialog();
  });
  elements.addHeaderButton.addEventListener("click", () => addCustomHeaderRow());
  elements.hostForm.addEventListener("submit", saveHost);
  elements.closeHostDialogButton.addEventListener("click", closeHostDialog);
  elements.cancelHostButton.addEventListener("click", closeHostDialog);
  elements.hostCertificate.addEventListener("change", syncForceSSL);
  elements.addCertificateButton.addEventListener("click", openCertDialog);
  elements.addFirstCertificateButton.addEventListener("click", openCertDialog);
  elements.addCustomCertificateButton.addEventListener("click", openCustomCertDialog);
  elements.closeCustomCertDialogButton.addEventListener("click", closeCustomCertDialog);
  elements.cancelCustomCertButton.addEventListener("click", closeCustomCertDialog);
  elements.customCertForm.addEventListener("submit", saveCustomCertificate);
  elements.customCertFile.addEventListener("change", () => loadPemFileInto(elements.customCertFile, elements.customCertPEM));
  elements.customCertKeyFile.addEventListener("change", () => loadPemFileInto(elements.customCertKeyFile, elements.customCertKey));
  elements.customCertDialog.addEventListener("click", (event) => {
    if (event.target === elements.customCertDialog) closeCustomCertDialog();
  });
  elements.certForm.addEventListener("submit", saveCertificate);
  elements.closeCertDialogButton.addEventListener("click", closeCertDialog);
  elements.cancelCertButton.addEventListener("click", closeCertDialog);
  elements.reloadNginxButton.addEventListener("click", reloadNginx);
  elements.wgServerForm.addEventListener("submit", saveWireGuardConfig);
  elements.wgAddPeerButton.addEventListener("click", createWireGuardPeer);
  elements.wgPeerConfigDownload.addEventListener("click", downloadWireGuardConfig);
  elements.wgPeerConfigClose.addEventListener("click", closeWireGuardPeerConfig);
  elements.fwModeLocal.addEventListener("click", () => {
    setFirewallMode("local", t("fw.modeLocalConfirm"));
  });
  elements.fwModeVpn.addEventListener("click", () => {
    setFirewallMode("vpn", t("fw.modeVpnConfirm"));
  });
  elements.fwModePublic.addEventListener("click", () => {
    setFirewallMode("public", t("fw.modePublicConfirm"));
  });
  elements.fwConfirmSecure.addEventListener("click", confirmSecureMode);
  elements.fwCloseSSH.addEventListener("click", closeFirewallSSH);
  elements.fwAllowForm.addEventListener("submit", saveFirewallAllowances);
  elements.wanForm.addEventListener("submit", saveWanConfig);
  elements.wanUp.addEventListener("click", wanConnect);
  elements.wanDown.addEventListener("click", wanDisconnect);
  elements.hsConfigToggleButton.addEventListener("click", () => {
    if (state.headscaleConfigOpen) {
      closeHeadscaleConfig();
    } else {
      openHeadscaleConfig();
    }
    renderHeadscale();
  });
  elements.hsConfigForm.addEventListener("submit", saveHeadscaleConfig);
  elements.hsRefreshButton.addEventListener("click", loadHeadscale);
  elements.hsUserForm.addEventListener("submit", createHeadscaleUser);
  elements.hsNodeRenameForm.addEventListener("submit", renameHeadscaleNode);
  elements.hsNodeRoutesForm.addEventListener("submit", saveHeadscaleRoutes);
  elements.hsNodeDeleteButton.addEventListener("click", deleteHeadscaleNode);
  elements.hsNodeCloseButton.addEventListener("click", closeHeadscaleNode);
  elements.hsNodeCloseIcon.addEventListener("click", closeHeadscaleNode);
  elements.hsRegisterButton.addEventListener("click", openHeadscaleRegister);
  elements.hsRegisterForm.addEventListener("submit", submitHeadscaleRegister);
  elements.hsRegisterCancel.addEventListener("click", closeHeadscaleRegister);
  elements.hsRegisterCloseIcon.addEventListener("click", closeHeadscaleRegister);
  elements.hsRegisterDone.addEventListener("click", closeHeadscaleRegister);
  elements.hsRegisterCopy.addEventListener("click", copyHeadscaleCommand);
  elements.hsModeRegisterButton.addEventListener("click", openHeadscaleRegister);
  elements.hsAdvertiseButton.addEventListener("click", advertiseLocalRoutes);
  elements.hsPolicyToggleButton.addEventListener("click", () => {
    state.headscalePolicyOpen = !state.headscalePolicyOpen;
    renderHeadscale();
  });
  elements.hsGroupForm.addEventListener("submit", (event) => {
    event.preventDefault();
    createPolicyEntry("groups", elements.hsGroupName, elements.hsGroupMembers);
  });
  elements.hsTagForm.addEventListener("submit", (event) => {
    event.preventDefault();
    createPolicyEntry("tags", elements.hsTagName, elements.hsTagMembers);
  });
  elements.hsRuleForm.addEventListener("submit", createPolicyRule);
  elements.hsSubnetRuleForm.addEventListener("submit", ensureSubnetRule);
  elements.hsNodeDialog.addEventListener("click", (event) => {
    if (event.target === elements.hsNodeDialog) closeHeadscaleNode();
  });
  elements.hsRegisterDialog.addEventListener("click", (event) => {
    if (event.target === elements.hsRegisterDialog) closeHeadscaleRegister();
  });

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

  elements.accessListDialog.addEventListener("click", (event) => {
    if (event.target === elements.accessListDialog) closeAccessListDialog();
  });

  async function initialize() {
    initTheme();
    await initI18n();
    await detectStaleUI();
    try {
      const payload = await api("/api/auth/me");
      state.user = payload.user;
      if (state.user?.mustChangePassword) {
        openPasswordDialog(true);
        return;
      }
      showDashboard();
      await loadAll();
      maybeOpenSetupWizard();
      window.setInterval(() => {
        if (!elements.dashboardView.hidden && state.activeSection === "overview" && !state.dashboardLoading) {
          loadDashboard({ silent: true });
        }
      }, 30000);
    } catch (_) {
      showLogin();
    }
  }

  // detectStaleUI compares the served UI version with the server version;
  // on mismatch the page reloads once to pick up the fresh embedded UI
  // instead of running stale cached JavaScript against a newer server.
  async function detectStaleUI() {
    let serverVersion = "";
    try {
      const payload = await api("/api/health");
      serverVersion = String(payload.version || "");
    } catch (_) {
      return; // health unreachable; nothing to compare
    }
    const uiVersion = document.querySelector('meta[name="ui-version"]')?.content || "";
    if (!uiVersion || !serverVersion || uiVersion === serverVersion) return;
    if (sessionStorage.getItem("staleUiReloaded") === serverVersion) {
      console.warn("UI version still stale after reload:", uiVersion, "server:", serverVersion);
      return;
    }
    sessionStorage.setItem("staleUiReloaded", serverVersion);
    window.location.reload();
    await new Promise(() => {}); // reloading; park this context
  }

  // Surface every uncaught error and promise rejection on screen so
  // failures are visible without opening devtools.
  window.addEventListener("error", (event) => {
    showToast(`JS: ${event.message} (${(event.filename || "").split("/").pop()}:${event.lineno})`, "error");
  });
  window.addEventListener("unhandledrejection", (event) => {
    const reason = event.reason instanceof Error ? `${event.reason.message}` : String(event.reason);
    showToast(`Promise: ${reason}`, "error");
  });

  initialize();
})();
