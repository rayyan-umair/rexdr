/**
 * rexdr - Frontend
 * e2e/console.spec.js - Every page of the console, against the live backend
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-09
 * Purpose : Opens every page as the administrator and checks that it
 *           renders its heading, shows no "could not load" panel, logs no
 *           console error and receives no server error or refusal from the
 *           API. Then exercises what people do most: open a control and
 *           see its sealed evidence, verify the vault chain, switch theme
 *           and glass effects, and sign out.
 *
 * --- Part of the REXDR platform. ---
 */

import { expect, test } from "@playwright/test";
import { adminCredentials, signIn, watch } from "./helpers";

const PAGES = [
  ["/", /readiness is/i],
  ["/controls", "Controls"],
  ["/coverage", "Detection coverage"],
  ["/evidence", "Evidence vault"],
  ["/risk", "Risk register"],
  ["/time-machine", "Time Machine"],
  ["/attestations", "Attestations"],
  ["/governance", "Exceptions and policies"],
  ["/reports", "Reports and audits"],
  ["/response", "Response"],
  ["/sources", "Intelligence and cloud"],
  ["/assistant", "Assistant"],
  ["/admin", "Administration"],
  ["/setup", "Setup"],
  ...["windows_event", "network_flow", "dns", "identity", "siem", "asset_discovery", "vulnerability"]
    .map((engine) => [`/detections/${engine}`, "Detections"]),
];

for (const [path, heading] of PAGES) {
  test(`${path} renders with no errors`, async ({ page }) => {
    const problems = watch(page);
    await page.goto(path);
    await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible();
    await page.waitForLoadState("networkidle");
    await expect(page.getByText("This view could not load")).toHaveCount(0);
    expect(problems, problems.join("\n")).toEqual([]);
  });
}

test("a control opens with its tests and evidence", async ({ page }) => {
  const problems = watch(page);
  await page.goto("/controls");
  await page.locator("table tbody tr").first().click();
  const drawer = page.getByRole("dialog");
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("heading").first()).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(drawer).toHaveCount(0);
  expect(problems, problems.join("\n")).toEqual([]);
});

test("the evidence chain verifies from the vault page", async ({ page }) => {
  const problems = watch(page);
  await page.goto("/evidence");
  const verify = page.getByRole("button", { name: /verify/i }).first();
  await verify.click();
  await expect(page.getByText(/intact|verified/i).first()).toBeVisible();
  expect(problems, problems.join("\n")).toEqual([]);
});

test("theme and glass effects switch and are remembered", async ({ page }) => {
  await page.goto("/");
  const root = page.locator("html");
  const before = await root.getAttribute("data-look");
  await page.getByRole("button", { name: /switch to (light|dark) theme/i }).click();
  await expect(root).not.toHaveAttribute("data-look", before);

  await page.getByRole("button", { name: "Reduce glass effects" }).click();
  await expect(root).toHaveAttribute("data-effects", "reduced");
  const blur = await page.locator(".glass").first().evaluate((el) => getComputedStyle(el).backdropFilter);
  expect(blur).toBe("none");
  await page.reload();
  await expect(root).toHaveAttribute("data-effects", "reduced");
  await page.getByRole("button", { name: "Turn glass effects back on" }).click();
  await expect(root).toHaveAttribute("data-effects", "full");
});

test("signing out ends the session", async ({ browser, baseURL }) => {
  // A session of its own: signing out revokes the session server-side, so
  // reusing the suite's saved cookie would sign every later test out too.
  const context = await browser.newContext({ baseURL, ignoreHTTPSErrors: true, storageState: { cookies: [], origins: [] } });
  const page = await context.newPage();
  await signIn(page, adminCredentials());
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  const me = await page.request.get("/api/gateway/auth/me", { headers: { "X-REXDR-Client": "web" } });
  expect(me.status()).toBe(401);
  await context.close();
});
