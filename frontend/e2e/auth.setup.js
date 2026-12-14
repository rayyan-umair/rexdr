/**
 * rexdr - Frontend
 * e2e/auth.setup.js - Signs the administrator in once for the suite
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-09
 * Purpose : Signs in through the real form (password, then authenticator
 *           code) and saves the session for every other test, so the
 *           suite needs one sign-in, not one per page.
 *
 * --- Part of the REXDR platform. ---
 */

import { test as setup } from "@playwright/test";
import { adminCredentials, signIn, watch } from "./helpers";

setup("administrator signs in with password and authenticator code", async ({ page }) => {
  const problems = watch(page);
  await signIn(page, adminCredentials());
  await page.context().storageState({ path: "e2e-results/.admin.json" });
  if (problems.length) throw new Error(problems.join("\n"));
});
