/**
 * rexdr - Frontend
 * e2e/setup.spec.js - The setup wizard, against the live backend
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-13
 * Purpose : Walks the setup wizard as the provider's administrator: every
 *           step opens, a bad address range is refused with a reason, the
 *           zones test passes, the capture step lists this server's cards,
 *           choosing an AI provider reveals only the fields it needs, and
 *           the review page lists every step. It never presses Apply, and it
 *           discards its draft at the end, so it is safe to run against an
 *           installation people use.
 *
 * --- Part of the REXDR platform. ---
 */

import { expect, test } from "@playwright/test";
import { watch } from "./helpers";

const STEPS = ["Organisation", "Network zones", "Traffic capture", "Windows and Active Directory", "Device discovery",
  "Cloud services", "Threat intelligence and vulnerabilities", "AI assistant", "Single sign-on", "Alerts and tickets",
  "Detection validation", "Review and apply"];

test.afterAll(async ({ browser }) => {
  // leave the installation as it was: drop whatever this suite saved to the draft
  const context = await browser.newContext({ storageState: "e2e-results/.admin.json", ignoreHTTPSErrors: true,
                                             baseURL: test.info().project.use.baseURL });
  await context.request.post("/api/setup/discard", { headers: { "X-REXDR-Client": "web" } });
  await context.close();
});

test("every setup step opens with no errors", async ({ page }) => {
  const problems = watch(page);
  await page.goto("/setup/organisation");
  await expect(page.getByRole("heading", { level: 1, name: "Setup" })).toBeVisible();
  const nav = page.getByRole("navigation", { name: "Setup steps" });
  for (const title of STEPS) await expect(nav.getByRole("link", { name: new RegExp(`^${title}`) })).toBeVisible();
  for (const title of STEPS) {
    await nav.getByRole("link", { name: new RegExp(`^${title}`) }).click();
    await expect(page.getByRole("heading", { level: 2, name: title === "Review and apply" ? "Review" : title })).toBeVisible();
  }
  await page.waitForLoadState("networkidle");
  await expect(page.getByText("This view could not load")).toHaveCount(0);
  expect(problems, problems.join("\n")).toEqual([]);
});

test("a bad zone is refused with a reason, a good one tests clean", async ({ page }) => {
  const problems = watch(page, { allow: [/status of 422/] });
  await page.goto("/setup/zones");
  await page.getByRole("button", { name: "Add a zone" }).click();
  const rows = page.getByRole("row");
  const last = rows.last();
  await last.getByRole("textbox").nth(0).fill("E2E test zone");
  await last.getByRole("textbox").nth(2).fill("10.300.0.0/16");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: "not an address range" })).toBeVisible();
  await last.getByRole("textbox").nth(2).fill("10.250.0.0/16");
  await page.getByRole("button", { name: "Test connection" }).click();
  await expect(page.getByText(/zones, no overlaps/).first()).toBeVisible();
  expect(problems, problems.join("\n")).toEqual([]);
});

test("the capture step lists this server's network cards with live rates", async ({ page }) => {
  const problems = watch(page);
  await page.goto("/setup/capture");
  const cards = page.getByRole("radiogroup", { name: "Capture network card" }).getByRole("radio");
  await expect(cards.first()).toBeVisible();
  await expect(cards.first()).toContainText(/packets\/s|measuring/);
  expect(problems, problems.join("\n")).toEqual([]);
});

test("choosing an AI provider shows only the fields it needs", async ({ page }) => {
  const problems = watch(page);
  await page.goto("/setup/ai");
  const provider = page.getByLabel("Provider");
  await provider.selectOption("");
  await expect(page.getByLabel("API key")).toHaveCount(0);
  await provider.selectOption("ollama");
  await expect(page.getByLabel("Address")).toBeVisible();
  await expect(page.getByLabel("API key")).toHaveCount(0);           // Ollama needs no key
  await provider.selectOption("anthropic");
  await expect(page.getByLabel("API key")).toBeVisible();
  expect(problems, problems.join("\n")).toEqual([]);
});

test("review lists every step and offers Apply only when it can", async ({ page }) => {
  const problems = watch(page);
  await page.goto("/setup/review");
  for (const title of STEPS.slice(0, -1)) await expect(page.locator(".review-row", { hasText: title })).toBeVisible();
  await expect(page.getByRole("button", { name: "Apply settings" })).toBeVisible();
  expect(problems, problems.join("\n")).toEqual([]);
});
