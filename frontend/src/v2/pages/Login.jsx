/**
 * rexdr - Frontend
 * v2/pages/Login.jsx - Sign-in
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : Password sign-in with a second step for an authenticator code,
 *           single sign-on when the organisation has configured it, the
 *           forced first-login password change, and the way into the demo
 *           workspace. Errors say what happened and what to do next.
 * Updated : 2026-12-09 - An organisation field for accounts outside the
 *           default organisation (MSSP clients, the sample organisation).
 *           Remembered on this browser; ?org=<id> fills it in.
 *
 * --- Part of the REXDR platform. ---
 */

import { useEffect, useState } from "react";
import { gateway } from "../../lib/api";
import { setDemo } from "../../lib/demo";
import { useSession } from "../session";
import { Monogram, Seal } from "../Seal";

const LINKS = [
  ["TST-VM-001", "pass", "a41c09…e2"], ["VT-AD-001", "pass", "77be3d…0f"], ["ATT-HR-001", "current", "c09a51…9b"],
  ["TST-IAM-001", "fail", "5e21fa…44"], ["case-1042", "sealed", "0bd7c2…1a"],
];

const ORG_KEY = "rexdr.org";

function rememberedOrg() {
  try {
    return new URLSearchParams(window.location.search).get("org") || window.localStorage.getItem(ORG_KEY) || "";
  } catch { return ""; }
}

export default function Login() {
  const { refresh } = useSession();
  const [form, setForm] = useState({ username: "", password: "", totp: "" });
  const [org, setOrg] = useState(rememberedOrg);
  const [showOrg, setShowOrg] = useState(() => Boolean(rememberedOrg()));
  const [step, setStep] = useState("password");
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [sso, setSso] = useState(null);
  const [change, setChange] = useState({ next: "", confirm: "" });

  useEffect(() => { gateway.ssoStatus().then(setSso).catch(() => setSso(null)); }, []);

  async function submit(e) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const tenant = org.trim().toLowerCase();
      const result = await gateway.login({ username: form.username, password: form.password,
                                           totp: step === "mfa" ? form.totp : undefined,
                                           ...(tenant ? { tenant_id: tenant } : {}) });
      try {
        if (tenant && tenant !== "default") window.localStorage.setItem(ORG_KEY, tenant);
        else window.localStorage.removeItem(ORG_KEY);
      } catch { /* storage unavailable: nothing to remember */ }
      if (result.mfa_required) { setStep("mfa"); return; }
      if (result.must_change_password) { setStep("change"); return; }
      await refresh();
    } catch (err) {
      setError(err.status === 423 ? "Too many failed attempts. The account is locked for 15 minutes."
             : err.message || "Sign-in failed.");
    } finally {
      setBusy(false);
    }
  }

  async function submitChange(e) {
    e.preventDefault();
    if (change.next !== change.confirm) { setError("The two new passwords do not match."); return; }
    setBusy(true);
    try {
      await gateway.changePassword({ current_password: form.password, new_password: change.next });
      await refresh();
    } catch (err) { setError(err.message); } finally { setBusy(false); }
  }

  function enterDemo() {
    setDemo(true);
    window.location.assign("/");
  }

  return (
    <main className="auth-wrap">
      <section className="auth-story" style={{ padding: "64px 72px", display: "flex", flexDirection: "column", justifyContent: "space-between" }}>
        <div className="row" style={{ gap: 12 }}>
          <Monogram size={38} />
          <span className="wordmark" style={{ fontSize: 17 }}>REXDR</span>
        </div>
        <div style={{ maxWidth: 560 }}>
          <h1 className="serif" style={{ fontSize: 64, lineHeight: 1.0, letterSpacing: "-0.03em" }}>
            Every control tested.<br />Every result sealed.
          </h1>
          <p className="muted" style={{ fontSize: 16, marginTop: 18, maxWidth: 46 + "ch" }}>
            Detection, response and compliance evidence in one chain - so the answer to
            “would we pass the audit?” is a link, not a spreadsheet.
          </p>
        </div>
        <ol aria-label="Recent evidence chain" style={{ listStyle: "none", display: "flex", gap: 0, alignItems: "center" }}>
          {LINKS.map(([subject, result, hash], i) => (
            <li key={subject} className="row" style={{ gap: 0 }}>
              <div className="glass" style={{ padding: "10px 12px", borderRadius: 8, minWidth: 112 }}>
                <div style={{ fontSize: 12, fontWeight: 600 }}>{subject}</div>
                <div className="mono faint" style={{ fontSize: 10.5 }}>{hash}</div>
                <div style={{ fontSize: 11.5, color: result === "fail" ? "var(--state-failing)" : "var(--state-passing)" }}>{result}</div>
              </div>
              {i < LINKS.length - 1 && <div style={{ width: 18, height: 1, background: "var(--accent)", opacity: 0.6 }} />}
            </li>
          ))}
        </ol>
      </section>

      <section className="auth-form">
        <div className="auth-seal" aria-hidden="true">
          <Seal score={100} size={720} microtext="Every control tested · every result sealed · REXDR" />
        </div>
        <div className="glass raised" style={{ width: "min(420px, 100%)", padding: 34, borderRadius: 12 }}>
          {step === "change" ? (
            <form onSubmit={submitChange} className="stack" style={{ gap: 16 }}>
              <div>
                <h2 className="serif" style={{ fontSize: 30 }}>Choose your password</h2>
                <p className="muted" style={{ marginTop: 6 }}>Your account was issued a temporary password. Set your own to continue.</p>
              </div>
              <div className="field"><label htmlFor="np">New password</label>
                <input id="np" className="input" type="password" autoComplete="new-password" required minLength={12}
                       value={change.next} onChange={(e) => setChange({ ...change, next: e.target.value })} /></div>
              <div className="field"><label htmlFor="cp">Confirm new password</label>
                <input id="cp" className="input" type="password" autoComplete="new-password" required
                       value={change.confirm} onChange={(e) => setChange({ ...change, confirm: e.target.value })} /></div>
              {error && <div role="alert" style={{ color: "var(--state-failing)", fontSize: 13 }}>{error}</div>}
              <button className="btn primary" disabled={busy}>Save password and continue</button>
            </form>
          ) : (
            <form onSubmit={submit} className="stack" style={{ gap: 16 }}>
              <div>
                <h2 className="serif" style={{ fontSize: 30 }}>{step === "mfa" ? "Confirm it's you" : "Sign in"}</h2>
                <p className="muted" style={{ marginTop: 6 }}>
                  {step === "mfa" ? "Enter the 6-digit code from your authenticator app." : "Use your REXDR account or your organisation's single sign-on."}
                </p>
              </div>
              {step === "password" ? (
                <>
                  <div className="field"><label htmlFor="u">Username</label>
                    <input id="u" className="input" autoComplete="username" required autoFocus
                           value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} /></div>
                  <div className="field"><label htmlFor="p">Password</label>
                    <input id="p" className="input" type="password" autoComplete="current-password" required
                           value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} /></div>
                  {showOrg ? (
                    <div className="field"><label htmlFor="o">Organisation ID</label>
                      <input id="o" className="input mono" autoComplete="organization" placeholder="default"
                             spellCheck={false} pattern="[a-zA-Z0-9\-]*"
                             value={org} onChange={(e) => setOrg(e.target.value)} /></div>
                  ) : (
                    <button type="button" className="btn ghost" style={{ alignSelf: "flex-start", paddingInline: 0 }}
                            onClick={() => setShowOrg(true)}>Signing in to another organisation?</button>
                  )}
                </>
              ) : (
                <div className="field"><label htmlFor="t">Authentication code</label>
                  <input id="t" className="input mono" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}"
                         maxLength={6} required autoFocus style={{ fontSize: 20, letterSpacing: "0.4em", height: 48 }}
                         value={form.totp} onChange={(e) => setForm({ ...form, totp: e.target.value.replace(/\D/g, "") })} /></div>
              )}
              {error && <div role="alert" style={{ color: "var(--state-failing)", fontSize: 13 }}>{error}</div>}
              <button className="btn primary" style={{ height: 42 }} disabled={busy}>
                {busy ? "Checking…" : step === "mfa" ? "Verify and sign in" : "Sign in"}
              </button>
              {step === "password" && sso?.enabled && (
                <a className="btn" style={{ height: 42 }} href="/api/gateway/sso/login">Sign in with single sign-on</a>
              )}
              <div style={{ borderTop: "1px solid var(--hairline)", paddingTop: 16, textAlign: "center" }}>
                <button type="button" className="btn ghost" onClick={enterDemo}>Explore the demo workspace</button>
              </div>
            </form>
          )}
        </div>
      </section>
    </main>
  );
}
