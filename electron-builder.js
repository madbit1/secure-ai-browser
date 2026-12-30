// electron-builder configuration.
// Azure Trusted Signing engages only when all four env vars are present —
// local dev builds (and any CI without the secrets) stay unsigned.
const azureSignOptions = (process.env.AZURE_TS_ENDPOINT &&
                          process.env.AZURE_TS_ACCOUNT &&
                          process.env.AZURE_TS_CERT_PROFILE &&
                          process.env.AZURE_TENANT_ID &&
                          process.env.AZURE_CLIENT_ID &&
                          process.env.AZURE_CLIENT_SECRET) ? {
  endpoint: process.env.AZURE_TS_ENDPOINT,
  codeSigningAccountName: process.env.AZURE_TS_ACCOUNT,
  certificateProfileName: process.env.AZURE_TS_CERT_PROFILE
} : null;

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
    target: ['nsis'],
    ...(azureSignOptions ? { azureSignOptions } : {})
  },
  nsis: {
    oneClick: false,
    allowToChangeInstallationDirectory: true,
    createDesktopShortcut: true,
    shortcutName: 'Secure AI Browser',
    include: 'installer.nsh'
  }
};
