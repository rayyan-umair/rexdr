/**
 * rexdr - Frontend
 * e2e/helpers.js - Shared pieces of the end-to-end suite
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-09
 * Updated : 2026-12-14 - Waits for the next authenticator code when the
 *           gateway says the current one was just used.
 * Purpose : Credentials (from the smoke test's state file or environment
 *           variables), RFC 6238 codes for the admin's authenticator, the
 *           sign-in flow as a person does it, and a watcher that fails a
 *           test on any console error, uncaught exception, server error or
 *           refused API call - the things a screenshot does not show.
 *
 * --- Part of the REXDR platform. ---
 */

import { createHmac } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { expect } from "@playwright/test";

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

function state() {
  const path = resolve(process.env.REXDR_STATE || "../.rexdr-smoke.json");
  return existsSync(path) ? JSON.parse(readFileSync(path, "utf8")) : {};
}

export function adminCredentials() {
  const saved = state().admin || {};
  const creds = {
    username: process.env.REXDR_ADMIN_USER || "admin",
    password: process.env.REXDR_ADMIN_PASSWORD || saved.password,
    totpSecret: process.env.REXDR_ADMIN_TOTP_SECRET || saved.totp_secret,
  };
  if (!creds.password || !creds.totpSecret) {
    throw new Error("No admin credentials. Run scripts/smoke_test.py first (it saves them to .rexdr-smoke.json), "
                    + "or set REXDR_ADMIN_PASSWORD and REXDR_ADMIN_TOTP_SECRET.");
  }
  return creds;
}

/** The sample organisation's GRC user, if scripts/seed_sample_data.py has run. */
export function sampleCredentials() {
  const saved = state().sample;
  return saved?.password ? { username: saved.username, password: saved.password, org: saved.organisation } : null;
}

// ---------------------------------------------------------------------------
// TOTP (RFC 6238, SHA-1, 6 digits, 30 s - as the gateway implements it)
// ---------------------------------------------------------------------------

function base32(secret) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of secret.replace(/=+$/, "").toUpperCase()) bits += alphabet.indexOf(ch).toString(2).padStart(5, "0");
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

export function totp(secret, at = Date.now()) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 1000 / 30)));
  const mac = createHmac("sha1", base32(secret)).update(counter).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

// ---------------------------------------------------------------------------
// Sign-in, the way a person does it
// ---------------------------------------------------------------------------

export async function signIn(page, { username, password, totpSecret, org }) {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password", { exact: true }).fill(password);
  if (org) {
    const toggle = page.getByRole("button", { name: "Signing in to another organisation?" });
    if (await toggle.isVisible()) await toggle.click();
    await page.getByLabel("Organisation ID").fill(org);
  }
  // Each step waits out nginx's sign-in rate limit (10 a minute per address)
  // rather than failing on it.
  const code = page.getByLabel("Authentication code");
  const submit = async (button, next) => {
    for (let attempt = 0; attempt < 10; attempt += 1) {
      await page.getByRole("button", { name: button, exact: true }).click();
      await page.getByRole("alert").waitFor({ state: "detached", timeout: 3000 }).catch(() => {});
      const settle = (locator, name) => locator.waitFor({ timeout: 20_000 }).then(() => name, () => null);
      const outcome = await Promise.race([
        ...next.map(([name, locator]) => settle(locator, name)),
        settle(page.getByRole("alert"), "alert"),
      ]);
      if (!outcome) throw new Error(`Nothing happened after pressing "${button}".`);
      if (outcome !== "alert") return outcome;
      const text = await page.getByRole("alert").innerText();
      if (/just used/i.test(text)) {
        // the gateway accepts each code once: wait for the authenticator's next one
        await page.waitForTimeout(30_500 - (Date.now() % 30_000));
        await code.fill(totp(totpSecret));
        continue;
      }
      if (!/too many requests/i.test(text)) throw new Error(`Sign-in refused: ${text}`);
      await page.waitForTimeout(7000);
    }
    throw new Error("Sign-in stayed rate-limited for over a minute.");
  };
  const nav = page.getByRole("navigation");
  if (await submit("Sign in", [["mfa", code], ["in", nav]]) === "mfa") {
    await code.fill(totp(totpSecret));
    await submit("Verify and sign in", [["in", nav]]);
  }
  await expect(page.getByRole("navigation")).toBeVisible();
}

// ---------------------------------------------------------------------------
// Watcher
// ---------------------------------------------------------------------------

/** Collects everything that went wrong on a page while a test ran. */
export function watch(page, { allow = [] } = {}) {
  const problems = [];
  const allowed = (text) => allow.some((pattern) => pattern.test(text));
  // Expected, not faults: nginx pacing sign-ins (429 on /auth/login, which
  // signIn waits out), an authenticator code that was just used (401 on
  // /auth/login; signIn waits for the next one, and throws on any other
  // refusal) and "who am I?" answering 401 while signed out. The
  // browser logs each as a console error without its URL, so each such
  // response excuses exactly one console line with its status, whichever
  // of the two events arrives first.
  const excused = { 429: 0, 401: 0 };
  const owed = { 429: [], 401: [] };
  page.on("response", (res) => {
    const url = res.url();
    if (!url.includes("/api/")) return;
    const login429 = res.status() === 429 && url.includes("/api/gateway/auth/login");
    const signedOut = res.status() === 401 && url.includes("/api/gateway/auth/me");
    const codeUsed = res.status() === 401 && url.includes("/api/gateway/auth/login");
    if (login429 || codeUsed || signedOut) {
      const line = owed[res.status()].shift();
      if (line) problems.splice(problems.indexOf(line), 1);
      else excused[res.status()] += 1;
      return;
    }
    const line = `${res.status()} ${res.request().method()} ${new URL(url).pathname}`;
    if ([401, 403, 429].includes(res.status()) || res.status() >= 500) {
      if (allowed(line)) return;
      problems.push(line);
      // the browser also logs this one to the console: excuse that line, the URL is reported here
      const echo = owed[res.status()]?.shift();
      if (echo) problems.splice(problems.indexOf(echo), 1);
      else if (res.status() in excused) excused[res.status()] += 1;
    }
  });
  page.on("console", (msg) => {
    if (msg.type() !== "error" || allowed(msg.text())) return;
    const status = Number(/status of (\d{3})/.exec(msg.text())?.[1]);
    if (excused[status] > 0) { excused[status] -= 1; return; }
    const line = `console: ${msg.text().slice(0, 300)}`;
    problems.push(line);
    if (owed[status]) owed[status].push(line);
  });
  page.on("pageerror", (err) => problems.push(`uncaught: ${String(err).slice(0, 300)}`));
  return problems;
}
