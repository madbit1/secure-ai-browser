const { contextBridge, ipcRenderer } = require('electron');

// Expose API to main world
const browserAPI = {
  createTab: (url, container) => ipcRenderer.invoke('create-tab', url, container),
  containersList: () => ipcRenderer.invoke('containers:list'),
  readerToggle: () => ipcRenderer.invoke('reader:toggle'),
  switchTab: (index) => ipcRenderer.invoke('switch-tab', index),
  closeTab: (index) => ipcRenderer.invoke('close-tab', index),
  navigate: (url) => ipcRenderer.invoke('navigate', url),
  goBack: () => ipcRenderer.invoke('go-back'),
  goForward: () => ipcRenderer.invoke('go-forward'),
  reload: () => ipcRenderer.invoke('reload'),
  
  // AI threat detection
  scanWebsite: (url) => ipcRenderer.invoke('scan-website', url),
  getProtectionStatus: () => ipcRenderer.invoke('get-protection-status'),
  setProtectionLevel: (level) => ipcRenderer.invoke('set-protection-level', level),
  runSecurityTest: (testType) => ipcRenderer.invoke('run-security-test', testType),

  // Tor
  torEnable: () => ipcRenderer.invoke('tor-enable'),
  torBridgesGet: () => ipcRenderer.invoke('tor:bridgesGet'),
  torBridgesSet: (cfg) => ipcRenderer.invoke('tor:bridgesSet', cfg),
  torDisable: () => ipcRenderer.invoke('tor-disable'),
  torStatus: () => ipcRenderer.invoke('tor-status'),
  torVerify: () => ipcRenderer.invoke('tor-verify'),
  torVerifyDeep: () => ipcRenderer.invoke('tor-verify-deep'),
  torNewIdentity: () => ipcRenderer.invoke('tor-new-identity'),
  torSetAutoRotate: (enabled, intervalSec) =>
    ipcRenderer.invoke('tor-auto-rotate', { enabled, intervalSec }),
  torAutoRotateStatus: () => ipcRenderer.invoke('tor-auto-rotate-status'),
  onFavDelete: (callback) => ipcRenderer.on('fav:delete', (e, url) => callback(url)),
  onTorStatusChanged: (callback) => ipcRenderer.on('tor-status-changed', (e, s) => callback(s)),
  onTorKillSwitch: (callback) => ipcRenderer.on('tor-kill-switch', (e, s) => callback(s)),

  // Encrypted password vault
  vaultInit: (masterPassword, email) => ipcRenderer.invoke('vault:init', { masterPassword, email }),
  vaultUnlock: (masterPassword) => ipcRenderer.invoke('vault:unlock', { masterPassword }),
  vaultLock: () => ipcRenderer.invoke('vault:lock'),
  vaultAdd: (entry) => ipcRenderer.invoke('vault:addEntry', entry),
  vaultList: () => ipcRenderer.invoke('vault:listEntries'),
  vaultDelete: (id) => ipcRenderer.invoke('vault:deleteEntry', id),
  vaultRequestReset: () => ipcRenderer.invoke('vault:requestPasswordReset'),
  vaultResetWithSecret: (secretKey, newMasterPassword) =>
    ipcRenderer.invoke('vault:resetWithSecret', { secretKey, newMasterPassword }),
  vaultRecoveryInfo: () => ipcRenderer.invoke('vault:getRecoveryInfo'),
  vaultSetAutoLock: (min) => ipcRenderer.invoke('app:set-setting', { key: 'vaultAutoLockMin', value: min }),
  
  // Tab management
  pinTab: (index) => ipcRenderer.invoke('pin-tab', index),
  
  // Download management
  openDownloadFolder: () => ipcRenderer.invoke('open-download-folder'),
  getDownloadFolder: () => ipcRenderer.invoke('get-download-folder'),
  setDownloadFolder: () => ipcRenderer.invoke('set-download-folder'),
  
  setChromeOverlay: (on) => ipcRenderer.invoke('chrome-overlay', on),
  chromeHeight: (px) => ipcRenderer.invoke('chrome-height', px),
  importBrowserBookmarks: () => ipcRenderer.invoke('import-browser-bookmarks'),
  openDefaultApps: () => ipcRenderer.invoke('open-default-apps'),
  pluginsList: () => ipcRenderer.invoke('plugins:list'),
  trustList: () => ipcRenderer.invoke('trust:list'),
  trustAdd: (host) => ipcRenderer.invoke('trust:add', host),
  trustRemove: (host) => ipcRenderer.invoke('trust:remove', host),
  setNativeTheme: (mode) => ipcRenderer.invoke('theme:set', mode),
  walletInit: (walletPassword) => ipcRenderer.invoke('wallet:init', { walletPassword }),
  walletUnlock: (walletPassword) => ipcRenderer.invoke('wallet:unlock', { walletPassword }),
  walletLock: () => ipcRenderer.invoke('wallet:lock'),
  walletStatus: () => ipcRenderer.invoke('wallet:status'),
  walletAdd: (card) => ipcRenderer.invoke('wallet:add', card),
  walletList: () => ipcRenderer.invoke('wallet:list'),
  walletReveal: (id, walletPassword) => ipcRenderer.invoke('wallet:reveal', { id, walletPassword }),
  walletDelete: (id) => ipcRenderer.invoke('wallet:delete', id),
  extList: () => ipcRenderer.invoke('ext:list'),
  extInstall: () => ipcRenderer.invoke('ext:install'),
  extToggle: (id) => ipcRenderer.invoke('ext:toggle', id),
  extRemove: (id) => ipcRenderer.invoke('ext:remove', id),
  extLoadUnpacked: () => ipcRenderer.invoke('ext:loadUnpacked'),
  extListChrome: () => ipcRenderer.invoke('ext:listChrome'),
  extRemoveChrome: (id) => ipcRenderer.invoke('ext:removeChrome', id),
  extToggleChrome: (id) => ipcRenderer.invoke('ext:toggleChrome', id),
  amoSearch: (query, page) => ipcRenderer.invoke('amo:search', { query, page }),
  amoInstall: (info) => ipcRenderer.invoke('amo:install', info),
  compatList: () => ipcRenderer.invoke('compat:list'),
  compatHas: (host) => ipcRenderer.invoke('compat:has', host),
  compatEnable: (host) => ipcRenderer.invoke('compat:enable', host),
  compatDisable: (host) => ipcRenderer.invoke('compat:disable', host),
  secLastCheck: () => ipcRenderer.invoke('sec:lastCheck'),
  secDeepCheckNow: () => ipcRenderer.invoke('sec:deepCheckNow'),
  clearData: (what) => ipcRenderer.invoke('clear-data', what),
  aiStatus: () => ipcRenderer.invoke('ai:status'),
  aiSetEnabled: (on) => ipcRenderer.invoke('ai:setEnabled', on),
  aiSetModel: (m) => ipcRenderer.invoke('ai:setModel', m),
  aiInstall: () => ipcRenderer.invoke('ai:install'),
  aiTest: () => ipcRenderer.invoke('ai:test'),
  legalStatus: () => ipcRenderer.invoke('legal:status'),
  legalText: () => ipcRenderer.invoke('legal:text'),
  legalAccept: () => ipcRenderer.invoke('legal:accept'),
  quitApp: () => ipcRenderer.invoke('app:quit'),
  reorderTab: (from, to) => ipcRenderer.invoke('reorder-tab', { from, to }),
  setChromeSheet: (px) => ipcRenderer.invoke('chrome-sheet', px),
  voteGet: (domain) => ipcRenderer.invoke('vote:get', domain),
  voteCast: (domain, vote) => ipcRenderer.invoke('vote:cast', { domain, vote }),
  appGetSettings: () => ipcRenderer.invoke('app:get-settings'),
  appActiveUrl: () => ipcRenderer.invoke('app:active-url'),
  // Save-password prompt: chrome shows the consent bar, decides flow back
  passwordSaveDecide: (id, action, secret) =>
    ipcRenderer.invoke('password-save:decide', { id, action, secret }),
  onPasswordSavePrompt: (cb) =>
    ipcRenderer.on('password-save-prompt', (_e, d) => cb(d)),
  vaultUnlockRecovery: (secretKey) =>
    ipcRenderer.invoke('vault:unlockRecovery', { secretKey }),
  vaultGenerateEmailCode: () => ipcRenderer.invoke('vault:generateEmailCode'),
  vaultRevokeEmailCode: () => ipcRenderer.invoke('vault:revokeEmailCode'),
  vaultEmailCodeStatus: () => ipcRenderer.invoke('vault:emailCodeStatus'),
  vaultGetEmail: () => ipcRenderer.invoke('vault:getUserEmail'),
  vaultSetEmail: (email) => ipcRenderer.invoke('vault:setUserEmail', { email }),
  appSetSetting: (key, value) => ipcRenderer.invoke('app:set-setting', { key, value }),
  zoomReset: () => ipcRenderer.invoke('zoom:reset'),
  onZoomLevel: (cb) => ipcRenderer.on('zoom-level', (_e, d) => cb(d)),
  onUiScale: (cb) => ipcRenderer.on('ui-scale', (_e, v) => cb(v)),
  onFocusUrl: (callback) => ipcRenderer.on('focus-url', () => callback()),
  onSecEvent: (callback) => ipcRenderer.on('sec-event', (e, ev) => callback(ev)),
  onTabsUpdated: (callback) => ipcRenderer.on('tabs-updated', (e, tabs) => callback(tabs)),
  onUrlChanged: (callback) => ipcRenderer.on('url-changed', (e, url) => callback(url)),
  onThreatAnalysis: (callback) => ipcRenderer.on('threat-analysis', (e, analysis) => callback(analysis)),
  onCookieHandled: (callback) => ipcRenderer.on('cookie-handled', (e, result) => callback(result)),
  onDownloadProgress: (callback) => ipcRenderer.on('download-progress', (e, data) => callback(data)),
  onDownloadComplete: (callback) => ipcRenderer.on('download-complete', (e, data) => callback(data)),
  onFindOpen: (callback) => ipcRenderer.on('find-open', () => callback()),
  onFindResult: (callback) => ipcRenderer.on('find-result', (e, r) => callback(r)),
  findText: (opts) => ipcRenderer.invoke('find:text', opts),
  findStop: () => ipcRenderer.invoke('find:stop'),
  appVersion: () => ipcRenderer.invoke('app:get-version'),
  updateCheck: () => ipcRenderer.invoke('update:check'),
  updateRestart: () => ipcRenderer.invoke('update:restart'),
  updateState: () => ipcRenderer.invoke('update:state'),
  onUpdateEvent: (callback) => ipcRenderer.on('update-event', (e, ev) => callback(ev))
};

// Expose API to main world
contextBridge.exposeInMainWorld('browserAPI', browserAPI);

console.log('✅ Preload script loaded successfully');
console.log('✅ browserAPI exposed with methods:', Object.keys(browserAPI));
