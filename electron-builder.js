// electron-builder configuration. Builds unsigned installers — there is
// no free code-signing path that clears SmartScreen (SignPath Foundation
// requires demonstrated adoption; can be revisited later).
module.exports = {
  appId: 'com.secureaibrowser.app',
  productName: 'Secure AI Browser',
  // No spaces: GitHub sanitizes uploaded asset names (spaces -> dots),
  // which left latest.yml pointing at a URL that 404s — every auto-update
  // stalled mid-download. One name everywhere: file, yml, release asset.
  artifactName: 'Secure-AI-Browser-Setup-${version}.${ext}',
  publish: {
    provider: 'github',
    owner: 'madbit1',
    repo: 'secure-ai-browser'
  },
  asar: false,
  directories: {
    output: 'dist'
  },
  files: [
    '**/*',
    '!dist/**',
    '!tests/**',
    '!fp-test/**',
    '!backend/tor-data/**',
    '!backend/.venv/**',
    '!backend/backend.log',
    '!backend/__pycache__/**',
    '!**/*.log'
  ],
  win: {
    target: ['nsis']
  },
  // Ship REPAIR.bat beside the exe (resources/) so the no-app repair path
  // stays discoverable on disk, not just in the Start Menu.
  extraResources: ['REPAIR.bat'],
  nsis: {
    oneClick: false,
    allowToChangeInstallationDirectory: true,
    createDesktopShortcut: true,
    shortcutName: 'Secure AI Browser',
    include: 'installer.nsh'
  }
};
