/**
 * rexdr - Frontend
 * e2e/sample.spec.js - The sample organisation, seen by its GRC lead
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-09
 * Purpose : When scripts/seed_sample_data.py has run, signs in to the
 *           "sample" organisation through the organisation field and checks
 *           the console shows its story: failing controls with reasons,
 *           owned risks with money attached, attestations left due, and
 *           the exceptions and policies it recorded. Skipped otherwise.
 *
 * --- Part of the REXDR platform. ---
 */

import { expect, test } from "@playwright/test";
import { sampleCredentials, signIn, watch } from "./helpers";

test.use({ storageState: { cookies: [], origins: [] } });

test("the sample organisation tells its story", async ({ page }) => {
  const creds = sampleCredentials();
  test.skip(!creds, "seed_sample_data.py has not run against this site");
  const problems = watch(page);
  await signIn(page, creds);

  await expect(page.getByRole("heading", { level: 1, name: /readiness is/i })).toBeVisible();
  await expect(page.locator("header.topbar").getByText("Northwind Credit Union")).toBeVisible();
  await page.goto("/risk");
  await expect(page.getByText(/Critical vulnerabilities are fixed within the patch SLA/).first()).toBeVisible();
  await page.goto("/attestations");
  await expect(page.getByText("Critical supplier security reviews completed").first()).toBeVisible();
  await page.goto("/governance");
  await expect(page.getByText("Guest Wi-Fi outside flow capture").first()).toBeVisible();
  await page.getByRole("group", { name: "Section" }).getByRole("button", { name: "Policies" }).click();
  await expect(page.getByText("Information Security Policy").first()).toBeVisible();
  expect(problems, problems.join("\n")).toEqual([]);
});
