/**
 * rexdr - Frontend
 * e2e/phone.spec.js - The console on a phone
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-09
 * Purpose : At phone width the rail becomes a drawer: it opens from the top
 *           bar, navigates, and closes again; pages render without
 *           sideways scrolling.
 *
 * --- Part of the REXDR platform. ---
 */

import { expect, test } from "@playwright/test";
import { watch } from "./helpers";

test("navigation drawer opens, navigates and closes", async ({ page }) => {
  const problems = watch(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Open navigation" }).click();
  await page.getByRole("link", { name: "Risk register" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Risk register" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Open navigation" })).toHaveAttribute("aria-expanded", "false");
  expect(problems, problems.join("\n")).toEqual([]);
});

for (const path of ["/", "/controls", "/risk", "/evidence"]) {
  test(`${path} fits the screen`, async ({ page }) => {
    await page.goto(path);
    await page.waitForLoadState("networkidle");
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(overflow).toBeLessThanOrEqual(1);
  });
}
