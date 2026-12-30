// electron-builder configuration. Builds unsigned installers — there is
// no free code-signing path that clears SmartScreen (SignPath Foundation
// requires demonstrated adoption; can be revisited later).
module.exports = {
  appId: 'com.secureaibrowser.app',
  productName: 'Secure AI Browser',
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
    '!backend/backend.log',
    '!backend/__pycache__/**',
    '!**/*.log'
  ],
  win: {
    target: ['nsis']
  },
  nsis: {
    oneClick: false,
    allowToChangeInstallationDirectory: true,
    createDesktopShortcut: true,
    shortcutName: 'Secure AI Browser',
    include: 'installer.nsh'
  }
};
