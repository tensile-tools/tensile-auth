import { defineConfig, devices } from '@playwright/test'

// Runs the example against the mock server from ../../test/mock-server.ts.
const env = { TENSILE_AUTH_URL: 'http://127.0.0.1:8787', TENSILE_AUTH_APP_KEY: 'tsx_test' }

export default defineConfig({
  testDir: 'e2e',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [['list']],
  use: { baseURL: 'http://localhost:3000', trace: 'off' },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: [
    { command: 'node ../../test/mock-server.ts 8787', url: 'http://127.0.0.1:8787/v1/openapi.json', reuseExistingServer: false },
    { command: 'next build && next start --port 3000', url: 'http://localhost:3000/sign-in', env, timeout: 180_000, reuseExistingServer: false },
  ],
})
