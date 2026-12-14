/**
 * rexdr - Frontend
 * playwright.config.js - End-to-end test configuration
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-09
 * Purpose : Runs the console end-to-end suite (e2e/) against a live REXDR
 *           installation through nginx - real sign-in, real APIs, real
 *           evidence - in Chromium, at desktop and phone sizes. Nothing is
 *           mocked: a page that renders here works for a person.
 *
 *           REXDR_URL           site to test (default https://localhost)
 *           REXDR_STATE         smoke test state file with the admin's
 *                               credentials (default ../.rexdr-smoke.json)
 *           REXDR_ADMIN_PASSWORD / REXDR_ADMIN_TOTP_SECRET  instead of it
 *           CHROME_PATH         use an installed Chrome instead of the
 *                               Playwright-managed Chromium
 *
 * Usage   : npx playwright install chromium   (once)
 *           REXDR_URL=https://rexdr.local npm run e2e
 *
 * --- Part of the REXDR platform. ---
 */

import { defineConfig, devices } from "@playwright/test";

const launchOptions = process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : {};

export default defineConfig({
  testDir: "./e2e",
  timeout: 45_000,
  expect: { timeout: 12_000 },
  fullyParallel: false,          // one sign-in, shared; nginx rate-limits sign-ins
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["list"], ["html", { open: "never", outputFolder: "e2e-report" }]] : "list",
  outputDir: "e2e-results",
  use: {
    baseURL: process.env.REXDR_URL || "https://localhost",
    ignoreHTTPSErrors: true,       // test environments use self-signed certificates
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    launchOptions,
  },
  projects: [
    { name: "sign-in", testMatch: /auth\.setup\.js/ },
    { name: "desktop", dependencies: ["sign-in"], testIgnore: [/auth\.setup\.js/, /phone\.spec\.js/],
      use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 }, storageState: "e2e-results/.admin.json" } },
    { name: "phone", dependencies: ["sign-in"], testMatch: /phone\.spec\.js/,
      use: { ...devices["Pixel 7"], storageState: "e2e-results/.admin.json" } },
  ],
});
