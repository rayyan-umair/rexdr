/**
 * rexdr - Frontend
 * lib/demo.js - Demo workspace
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : A self-contained, clearly labelled demo workspace for a
 *           fictional organisation, so REXDR can be explored, presented and
 *           tested without a live deployment. It answers the same API paths
 *           as the real services from the real control catalog (generated
 *           from the backend YAML), with deterministic data so screens look
 *           identical on every run. Writes are applied in memory only. The
 *           demo is entered from the sign-in screen and announced in the top
 *           bar the whole time it is active.
 * Updated : 2026-12-13 - The setup wizard's routes (lib/demo-setup.js).
 *
 * --- Part of the REXDR platform. ---
 */

import catalog from "./demo-catalog.json";
import { setupAnswer } from "./demo-setup";

const KEY = "rexdr.demo";
export const DEMO_ORG = "Northwind Credit Union";

export const isDemo = () => {
  try { return window.localStorage.getItem(KEY) === "1" || import.meta.env.VITE_DEMO === "1"; }
  catch { return import.meta.env.VITE_DEMO === "1"; }
};
export const setDemo = (on) => {
  try { on ? window.localStorage.setItem(KEY, "1") : window.localStorage.removeItem(KEY); } catch { /* storage blocked */ }
};

// ---------------------------------------------------------------------------
// Deterministic generation
// ---------------------------------------------------------------------------

function seeded(seed) {
  let s = seed >>> 0;
  return () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
}
const hash = (text) => [...text].reduce((h, c) => (Math.imul(h, 31) + c.charCodeAt(0)) >>> 0, 7);
const hex = (n, seed) => { const r = seeded(seed); return Array.from({ length: n }, () => Math.floor(r() * 16).toString(16)).join(""); };
const NOW = new Date();
const ago = (minutes) => new Date(NOW.getTime() - minutes * 60000).toISOString();
const ahead = (minutes) => new Date(NOW.getTime() + minutes * 60000).toISOString();

const FAILING = {
  "ISO27001:A.8.8": "Failing: Critical vulnerabilities are fixed within the patch SLA",
  "ISO27001:A.8.2": "Failing: Privileged group changes are reviewed",
  "ISO27001:A.8.15": "Failing: Every Windows target sent security logs recently",
  "ISO27001:A.5.9": "Failing: No unknown hosts on the network",
  "CSF:ID.RA-01": "Failing: Critical vulnerabilities are fixed within the patch SLA",
  "CSF:PR.AA-05": "Failing: Privileged group changes are reviewed",
  "CSF:PR.PS-04": "Failing: Every Windows target sent security logs recently",
  "CSF:ID.AM-01": "Failing: No unknown hosts on the network",
  "CSF:PR.PS-02": "Failing: Critical vulnerabilities are fixed within the patch SLA",
};
const EXCEPTED = { "ISO27001:A.8.22": "Failure accepted until 2027-02-28: Legacy core-banking VLAN",
                   "CSF:PR.IR-01": "Failure accepted until 2027-02-28: Legacy core-banking VLAN" };

function stateFor(uid, testCount) {
  if (FAILING[uid]) return ["failing", FAILING[uid]];
  if (EXCEPTED[uid]) return ["excepted", EXCEPTED[uid]];
  const r = seeded(hash(uid))();
  if (!testCount) {
    // The demo organisation evidences most unmapped controls through its own uploaded attestations.
    if (r < 0.7) return ["passing", "Evidenced by a current custom attestation."];
    if (r < 0.88) return ["at_risk", "Incomplete evidence: custom attestation overdue"];
    return ["not_assessed", "No test or attestation is mapped."];
  }
  if (r < 0.14) return ["at_risk", "Incomplete evidence: attestation overdue"];
  if (r < 0.18) return ["not_assessed", "No current evidence yet."];
  return ["passing", "All mapped tests pass."];
}

const testsByControl = {};
for (const t of catalog.tests) for (const c of t.controls) (testsByControl[c] ||= []).push(t);

function controlsFor(framework) {
  const fw = catalog.frameworks.find((f) => f.id === framework);
  if (!fw) return [];
  return fw.controls.map(([ref, title, group, groupTitle]) => {
    const uid = `${framework}:${ref}`;
    const tests = testsByControl[uid] || [];
    const [state, reason] = stateFor(uid, tests.length);
    return { uid, framework, ref, title, group, group_title: groupTitle, state, reason, tests: tests.length,
             detections: catalog.detections.filter((d) => d.controls.includes(uid)).length };
  });
}

function counts(controls) {
  const c = { failing: 0, at_risk: 0, not_assessed: 0, excepted: 0, passing: 0, not_applicable: 0 };
  controls.forEach((x) => { c[x.state] += 1; });
  return c;
}
const WEIGHT = { passing: 1, excepted: 0.75, at_risk: 0.5, failing: 0, not_assessed: 0 };
const score = (controls) => Math.round(1000 * controls.reduce((s, c) => s + (WEIGHT[c.state] ?? 0), 0) / Math.max(controls.length, 1)) / 10;

function frameworkSummary(id) {
  const controls = controlsFor(id);
  const automated = controls.filter((c) => (testsByControl[c.uid] || []).some((t) => t.kind !== "attestation")).length;
  return { framework: id, score: score(controls), counts: counts(controls), controls_total: controls.length,
           controls_applicable: controls.length, automated_controls: automated,
           manual_only_controls: controls.filter((c) => (testsByControl[c.uid] || []).length && !(testsByControl[c.uid] || []).some((t) => t.kind !== "attestation")).length,
           unmapped_controls: controls.filter((c) => !c.tests).length,
           automated_share_pct: Math.round(1000 * automated / controls.length) / 10, as_of: NOW.toISOString() };
}

function histogram(p50, seed) {
  const r = seeded(seed);
  return Array.from({ length: 24 }, (_, i) => ({ from: i * p50 / 6, to: (i + 1) * p50 / 6,
    count: Math.round(i === 0 ? 5200 : 3200 * Math.exp(-((i - 5) ** 2) / 18) * (0.85 + r() * 0.3)) }));
}

const RISKS = [
  ["Critical vulnerabilities are fixed within the patch SLA - control failure", "TST-VM-001", "Exploitation of an unpatched, internet-reachable or internal service. Latest result: 3 vulnerabilities with CVSS >= 9.0 open longer than 30 days.", 72000, 410000, 2600000, "mitigate", "Infrastructure lead", ["ISO27001:A.8.8", "CSF:ID.RA-01"]],
  ["Privileged group changes are reviewed - control failure", "TST-IAM-001", "Privilege abuse through an unreviewed group change. Latest result: 2 privileged group changes in the last 7 days have not been reviewed.", 48000, 300000, 2100000, "mitigate", "Identity team", ["ISO27001:A.8.2", "CSF:PR.AA-05"]],
  ["Every Windows target sent security logs recently - control failure", "TST-LG-001", "Undetected intrusion during a logging gap. Latest result: 1 of 14 log sources silent for over 6 hours.", 41000, 260000, 1900000, "mitigate", "SOC manager", ["ISO27001:A.8.15", "CSF:PR.PS-04"]],
  ["Ransomware through exposed remote access", null, "Credential stuffing against the member VPN portal leads to ransomware on file servers.", 90000, 240000, 3100000, "mitigate", "CISO", ["ISO27001:A.8.5", "CSF:PR.AA-03"]],
  ["No unknown hosts on the network - control failure", "TST-AM-002", "Compromise through an unmanaged or unknown asset. Latest result: 2 hosts on the network are not in the approved inventory.", 22000, 120000, 940000, "mitigate", null, ["ISO27001:A.5.9", "CSF:ID.AM-01"]],
  ["Legacy core-banking VLAN cannot be segmented before migration", null, "Flat network segment hosting the core-banking batch servers until the Q2 2027 migration.", 18000, 95000, 780000, "accept", "COO", ["ISO27001:A.8.22"]],
];

function risks() {
  return RISKS.map(([title, source, description, p10, p50, p90, treatment, owner, controls], i) => ({
    risk_id: `risk-${i + 1}`, title, description, source: source ? "auto" : "manual", source_ref: source, controls,
    asset_ids: [], owner, status: treatment === "accept" ? "accepted" : "open", treatment,
    treatment_plan: treatment === "accept" ? "Accepted by COO until core migration completes." : null,
    due_date: null, likelihood: 3 + (i % 2), impact: 3 + (i < 3 ? 1 : 0),
    fair_inputs: { tef: [1, 4, 12], vuln: [0.15, 0.35, 0.7], lm: [40000, 250000, 2500000], customised: !source },
    fair_results: { iterations: 20000, mean: Math.round(p50 * 1.35), p10, p50, p90, p95: Math.round(p90 * 1.4),
                    prob_any_loss: 0.71, histogram: histogram(p50, i + 3),
                    exceedance: [0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.99].map((q) => ({ probability: Math.round((1 - q) * 100) / 100, loss: Math.round(p50 * (0.5 + q * q * 6)) })) },
    created_at: ago(60 * 24 * (12 - i)), updated_at: ago(30 * (i + 1)),
  }));
}

// ---------------------------------------------------------------------------
// Mutable demo state
// ---------------------------------------------------------------------------

const state = {
  approvals: [
    { approval_id: "ap-7f31", case_id: "case-1042", chain_id: "chain-88a", entity_id: "svc_backup", playbook_id: "identity-compromise",
      action_type: "disable_ad_account", status: "pending", requested_by: "playbook:identity-compromise", requested_at: ago(14),
      expires_at: ahead(226), reason: "Matched playbook 'Identity Compromise Containment' on critical chain", reversible: true },
    { approval_id: "ap-7f32", case_id: "case-1042", chain_id: "chain-88a", entity_id: "svc_backup", playbook_id: "identity-compromise",
      action_type: "revoke_kerberos_tickets", status: "pending", requested_by: "playbook:identity-compromise", requested_at: ago(14),
      expires_at: ahead(226), reason: "Matched playbook 'Identity Compromise Containment' on critical chain", reversible: false },
    { approval_id: "ap-6c10", case_id: "case-1037", entity_id: "j.okafor", action_type: "disable_ad_account", status: "executed",
      requested_by: "playbook:identity-compromise", requested_at: ago(60 * 26), decided_by: "m.reyes", decided_at: ago(60 * 25.6),
      decision_note: "Confirmed with user's manager - laptop reported stolen.", executed_at: ago(60 * 25.6),
      result: "AD account 'j.okafor' disabled via Identity engine.", reversible: true, expires_at: ago(60 * 22) },
  ],
};

const CASES = [
  ["case-1042", "critical", "Kerberoasting and anomalous authentication for svc_backup", "svc_backup", "investigating", "m.reyes", 170],
  ["case-1041", "high", "Beaconing to rare TLD from FIN-WS-118", "10.20.4.118", "open", null, 1290],
  ["case-1039", "high", "Port scan followed by internal pivot from guest Wi-Fi", "192.168.100.42", "contained", "a.chen", 640],
  ["case-1037", "critical", "Credential misuse from stolen laptop", "j.okafor", "eradicated", "m.reyes", 3200],
  ["case-1031", "medium", "NXDOMAIN storm from print server", "10.10.1.55", "closed", "a.chen", null],
];

const cases = () => CASES.map(([case_id, severity, title, entity_id, status, owner, slaMin], i) => ({
  case_id, severity, title, entity_id, status, owner, chain_id: `chain-${i}`, created_at: ago(60 * (3 + i * 20)),
  sla_due_at: slaMin ? ahead(slaMin - (i === 1 ? 1500 : 0)) : null, sla_breached: i === 1, sla_remaining_minutes: slaMin ? (i === 1 ? -210 : slaMin) : null,
  is_closed: status === "closed", analyst: "REXDR Automated Response", chain_hash: hex(64, i + 40),
  actions_taken: i === 0 ? ["Administrator alert sent", "Approval requested: disable ad account for 'svc_backup'."] : ["Administrator alert sent"],
}));

const DETECTIONS = [
  ["AD-001", "identity", "critical", "Kerberos service ticket requested with RC4 for svc_backup", "svc_backup", "T1558.003", 18],
  ["AD-003", "identity", "high", "Anomalous authentication for svc_backup from FIN-WS-118", "svc_backup", "T1078", 21],
  ["STRIKE-002", "network_flow", "high", "Regular 30s beaconing from 10.20.4.118 to 185.243.x.x", "10.20.4.118", "T1071", 95],
  ["DNS-005", "dns", "medium", "Lookups under rare TLD .zip from 10.20.4.118", "10.20.4.118", "T1583.001", 102],
  ["VULN-001", "vulnerability", "critical", "CVE-2026-21471 (CVSS 9.8) on 10.10.2.31 OpenSSH", "10.10.2.31", "T1190", 300],
  ["LC-001", "windows_event", "high", "Burst of 46 failed logons against DC01", "10.10.3.77", "T1110", 420],
  ["CLD-001", "cloud_sources", "high", "MFA fatigue against cfo@northwind-cu.example", "cfo@northwind-cu.example", "T1621", 610],
  ["INTEL-001", "intel", "high", "Threat intel match: 185.243.115.84 (Feodo Tracker)", "10.20.4.118", "T1071", 98],
];

function detections(engine) {
  return DETECTIONS.filter((d) => !engine || d[1] === engine).map(([code, eng, severity, title, entity, tech, min], i) => ({
    detection_id: `det-${hex(8, i + 9)}`, detection_code: code, engine_id: eng, severity, title, description: title,
    entity_id: entity, entity_type: entity.includes(".") && !entity.includes("@") ? "ip_address" : "user_account",
    mitre_technique: tech, mitre_tactic: "", timestamp: ago(min), status: "open", risk_contribution: 40, evidence: [],
  }));
}

function evidence(limit = 40) {
  const kinds = [["control_test", "TST-VM-001", "assurance"], ["validation_run", "VT-AD-001", "validation"],
    ["approval", "ap-7f31", "response"], ["case_file", "case-1042", "response"], ["platform_audit", "platform-audit-log", "gateway"],
    ["attestation", "ATT-HR-001", "assurance"], ["control_test", "TST-LG-001", "assurance"], ["risk_change", "risk-1", "assurance"],
    ["control_test", "TST-PLT-001", "assurance"], ["exception", "ex-2001", "assurance"]];
  return Array.from({ length: limit }, (_, i) => {
    const [kind, subject, source] = kinds[i % kinds.length];
    return { seq: 48211 - i, evidence_id: `${hex(8, i + 1)}-${hex(4, i + 2)}-${hex(4, i + 3)}-${hex(12, i + 4)}`, kind, subject, source,
             tenant_id: "default", actor: source, control_ids: kind === "control_test" ? ["ISO27001:A.8.8"] : [],
             observed_at: ago(i * 7 + 2), valid_from: ago(i * 7 + 2), recorded_at: ago(i * 7 + 2),
             payload_hash: hex(64, i + 100), prev_hash: hex(64, i + 201), record_hash: hex(64, i + 200),
             payload: { status: i % 4 === 0 ? "fail" : "pass", summary: "Recorded by the REXDR control engine." } };
  });
}

function techniques() {
  const tests = catalog.detections;
  const byTech = {};
  tests.forEach((d, i) => {
    const r = seeded(hash(d.code))();
    const validation = d.engine === "cloud_sources" ? "not_run" : r < 0.72 ? "pass" : r < 0.82 ? "fail" : r < 0.9 ? "stale" : "not_run";
    const entry = (byTech[d.technique] ||= { technique: d.technique, tactic: d.tactic, detections: [], state: "untested" });
    entry.detections.push({ code: d.code, title: d.title, engine: d.engine, validation });
  });
  const rank = { pass: 3, stale: 2, fail: 1 };
  Object.values(byTech).forEach((e) => {
    const best = Math.max(0, ...e.detections.map((x) => rank[x.validation] || 0));
    e.state = { 3: "validated", 2: "stale", 1: "failed", 0: "untested" }[best];
  });
  const items = Object.values(byTech);
  return { techniques: items, detections: tests.length,
           summary: ["validated", "stale", "failed", "untested"].reduce((o, s) => ({ ...o, [s]: items.filter((e) => e.state === s).length }), {}) };
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

const delay = (value) => new Promise((resolve) => setTimeout(() => resolve(value), 120 + Math.random() * 160));

export async function demoResponse(path, options = {}) {
  const method = (options.method || "GET").toUpperCase();
  const [route, query = ""] = path.split("?");
  const params = Object.fromEntries(new URLSearchParams(query));
  const body = typeof options.body === "string" ? JSON.parse(options.body || "{}") : {};
  if (route.startsWith("/setup/")) return delay(null).then(() => setupAnswer(route, method, body));
  return delay(answer(route, params, method, body));
}

function answer(route, params, method, body) {
  const fw = params.framework || "ISO27001";

  // -- Gateway ----------------------------------------------------------------
  if (route === "/gateway/auth/me") return { user_id: "u-1", username: "a.morgan", display_name: "Alex Morgan",
    role: "admin", session_role: "admin", role_label: "Administrator", totp_enabled: true, tenant_id: "default" };
  if (route === "/gateway/auth/logout") return { signed_out: true };
  if (route === "/gateway/sso/status") return { enabled: true, issuer: "https://login.microsoftonline.com/northwind" };
  if (route === "/gateway/users") return { users: [
    ["a.morgan", "Alex Morgan", "admin"], ["m.reyes", "Maya Reyes", "responder"], ["a.chen", "Ari Chen", "analyst"],
    ["p.lindqvist", "Petra Lindqvist", "grc"], ["kpmg.audit", "External auditor", "auditor"], ["board.view", "Board viewer", "viewer"],
  ].map(([username, display_name, role], i) => ({ user_id: `u-${i + 1}`, username, display_name, role, is_active: true,
    totp_enabled: role !== "viewer", role_label: { admin: "Administrator", responder: "Incident Responder", analyst: "Security Analyst",
    grc: "GRC Lead", auditor: "External Auditor", viewer: "Viewer" }[role], last_login: ago(60 * (i * 9 + 1)),
    expires_at: role === "auditor" ? ahead(60 * 24 * 21) : null, sso_subject: i < 4 ? "entra" : null })) };
  if (route === "/gateway/audit-log") return { entries: Array.from({ length: 24 }, (_, i) => ({
    entry_id: `al-${i}`, ts: ago(i * 11 + 1), actor: ["m.reyes", "p.lindqvist", "a.chen", "a.morgan"][i % 4],
    role: ["responder", "grc", "analyst", "admin"][i % 4], action: i % 5 === 0 ? "auth.login" : "api.request",
    method: i % 5 === 0 ? null : ["POST", "PATCH", "POST", "PUT"][i % 4],
    path: ["/api/response/approvals/ap-6c10/approve", "/api/assurance/exceptions", "/api/dns/detections/det-1", "/api/assurance/assets/10.10.2.31"][i % 4],
    outcome: i === 7 ? "denied" : "allowed", ip: "10.10.3.20", sealed: i > 3 })) };
  if (route === "/gateway/fleet") return { checked_at: NOW.toISOString(), expected_version: "2.0.0", version_drift: [],
    services: ["gateway", "vault", "assurance", "validation", "windows_event", "network_flow", "dns", "identity", "siem",
      "response", "asset_discovery", "vulnerability", "cloud_sources", "intel", "ai_gateway", "integrations"].map((service, i) =>
      ({ service, status: i === 12 ? "degraded" : "healthy", version: "2.0.0" })) };

  // -- Assurance --------------------------------------------------------------
  if (route === "/assurance/frameworks") return { frameworks: catalog.frameworks.map((f) => ({ ...f, controls: f.controls.length,
    enabled: ["ISO27001", "CSF"].includes(f.id), soa: f.id === "ISO27001" })) };
  if (route === "/assurance/posture") {
    const frameworks = ["ISO27001", "CSF"].map(frameworkSummary);
    const failing = [...controlsFor("ISO27001"), ...controlsFor("CSF")].filter((c) => c.state === "failing");
    const r = risks().filter((x) => x.status !== "closed").sort((a, b) => b.fair_results.p50 - a.fair_results.p50);
    return { as_of: NOW.toISOString(), readiness: Math.round(10 * frameworks.reduce((s, f) => s + f.score, 0) / 2) / 10,
      frameworks, failing_controls: failing, top_risks: r, currency: "USD",
      exposure: { p10: 318000, p50: 1080000, p90: 4150000, mean: 1610000 } };
  }
  if (route === "/assurance/controls") {
    let items = controlsFor(fw);
    if (params.state) items = items.filter((c) => c.state === params.state);
    if (params.q) items = items.filter((c) => `${c.ref} ${c.title}`.toLowerCase().includes(params.q.toLowerCase()));
    const all = controlsFor(fw);
    return { framework: fw, count: items.length, controls: items, score: score(all), counts: counts(all) };
  }
  if (route.startsWith("/assurance/controls/")) {
    const uid = decodeURIComponent(route.split("/").pop());
    const [framework] = uid.split(":");
    const c = controlsFor(framework).find((x) => x.uid === uid);
    const tests = (testsByControl[uid] || []).map((t, i) => {
      const failing = c.state === "failing" && i === 0;
      const st = t.kind === "attestation" ? (c.state === "at_risk" ? "overdue" : "current") : failing ? "fail" : "pass";
      return { ...t, state: st, detail: failing ? c.reason.replace("Failing: ", "") + " - 3 findings" : t.kind === "attestation"
        ? (st === "current" ? "Valid until 2027-06-30." : "Lapsed 2026-11-30.") : "Passed on the latest run.",
        finished_at: ago(20 + i * 7), evidence_id: `${hex(8, i + 7)}-${hex(4, i)}-${hex(4, i + 1)}-${hex(12, i + 2)}` };
    });
    return { ...c, tests, detections: catalog.detections.filter((d) => d.controls.includes(uid)),
      exceptions: EXCEPTED[uid] ? [{ exception_id: "ex-2001", title: "Legacy core-banking VLAN", status: "active", expires_at: "2027-02-28T23:59:59Z", risk_owner: "COO" }] : [],
      policies: uid.startsWith("ISO27001:A.5") ? [{ policy_id: "pol-1", title: "Information Security Policy", version: "4.2", owner: "CISO", review_due: "2027-03-31" }] : [],
      applicability: null, evidence: evidence(6).map((e) => ({ ...e, control_ids: [uid] })),
      crosswalk: [...new Set(tests.flatMap((t) => t.controls))].filter((x) => x !== uid && !x.startsWith("SOC2") && !x.startsWith("PCI4"))
        .slice(0, 8).map((x) => { const [f, ref] = x.split(":"); const m = catalog.frameworks.find((y) => y.id === f)?.controls.find((y) => y[0] === ref);
          return { uid: x, framework: f, ref, title: m?.[1] || "" }; }) };
  }
  if (route === "/assurance/posture/trend") {
    const target = frameworkSummary(fw).score;
    return { framework: fw, points: Array.from({ length: 90 }, (_, i) => ({ snapshot_date: ago(60 * 24 * (89 - i)).slice(0, 10),
      score: Math.round(10 * (target - 17 * Math.exp(-i / 26) + Math.sin(i / 5) * 0.9 - (i > 80 ? (i - 80) * 0.35 : 0))) / 10 })) };
  }
  if (route === "/assurance/posture/as-of") {
    const at = new Date(params.at || NOW);
    const daysBack = Math.max(0, (NOW - at) / 86400000);
    const all = controlsFor(fw);
    const then = all.map((c) => {
      const r = seeded(hash(c.uid + "past"))();
      if (FAILING[c.uid] && daysBack > 9) return { ...c, state: c.uid.includes("8.8") || c.uid.includes("RA-01") ? "at_risk" : "passing" };
      if (c.state === "passing" && r < daysBack / 220) return { ...c, state: "at_risk" };
      return c;
    });
    return { as_of: at.toISOString(), framework: fw, score: score(then), counts: counts(then), score_now: score(all),
      controls: then, changed_since: then.filter((c, i) => c.state !== all[i].state).map((c, i) => ({ ...c, then: c.state,
        now: all.find((x) => x.uid === c.uid).state })) };
  }
  if (route === "/assurance/tests") return { tests: catalog.tests.filter((t) => !params.kind || t.kind === params.kind) };
  if (route.match(/^\/assurance\/tests\/[^/]+\/run$/)) return { status: "pass", summary: "Test re-run complete." };
  if (route === "/assurance/attestations") return { attestations: catalog.tests.filter((t) => t.kind === "attestation").map((t, i) => ({
    ...t, state: i === 0 || i === 7 ? "overdue" : i === 3 ? "due" : "current",
    detail: i === 0 || i === 7 ? "Lapsed 2026-11-30." : i === 3 ? "No submission yet." : `Valid until 2027-0${(i % 8) + 1}-15.`,
    submissions: i % 3 === 1 ? [{ submission_id: `s-${i}`, submitted_by: "p.lindqvist", submitted_at: ago(60 * 24 * (20 + i)), status: "approved", files: [{ name: "evidence.pdf", sha256: hex(64, i) }] }] : [] })) };
  if (route.match(/^\/assurance\/attestations\/[^/]+\/submit$/)) return { submission_id: "s-new", evidence_id: hex(8, 3), valid_until: ahead(525600) };
  if (route === "/assurance/exceptions" && method === "POST") return { ...body, exception_id: "ex-new", status: "active" };
  if (route === "/assurance/exceptions") return { exceptions: [
    { exception_id: "ex-2001", scope_type: "control", scope_id: "ISO27001:A.8.22", title: "Legacy core-banking VLAN",
      reason: "Core-banking batch servers cannot be re-addressed before the vendor migration in Q2 2027.",
      compensating_control: "Dedicated jump host with session recording; flow monitoring on the VLAN.", risk_owner: "COO",
      requested_by: "p.lindqvist", approved_by: "p.lindqvist", created_at: ago(60 * 24 * 40), expires_at: "2027-02-28T23:59:59Z", status: "active" },
    { exception_id: "ex-2002", scope_type: "asset", scope_id: "10.10.9.14", title: "Lab printer outside inventory",
      reason: "Facilities-managed printer on the training-room VLAN, tracked in the facilities register.", compensating_control: null,
      risk_owner: "Facilities manager", requested_by: "p.lindqvist", approved_by: "p.lindqvist", created_at: ago(60 * 24 * 90),
      expires_at: ago(60 * 24 * 2), status: "expired" }] };
  if (route === "/assurance/policies") return { policies: [
    ["Information Security Policy", "4.2", "CISO", "2027-03-31", ["ISO27001:A.5.1", "CSF:GV.PO-01"]],
    ["Access Control Standard", "2.1", "Identity lead", "2027-01-15", ["ISO27001:A.5.15", "ISO27001:A.5.18"]],
    ["Vulnerability Management Standard", "3.0", "Infrastructure lead", "2026-12-20", ["ISO27001:A.8.8"]],
    ["Incident Response Plan", "5.4", "SOC manager", "2027-05-01", ["ISO27001:A.5.24", "ISO27001:A.5.26"]],
  ].map(([title, version, owner, review_due, controls], i) => ({ policy_id: `pol-${i}`, title, version, owner, review_due, controls,
    approved_by: "Executive Risk Committee", approved_at: ago(60 * 24 * (100 + i * 30)) })) };
  if (route === "/assurance/risks") return { risks: risks(), currency: "USD" };
  if (route.startsWith("/assurance/risks/")) return risks().find((r) => r.risk_id === route.split("/").pop());
  if (route === "/assurance/audits") return { audits: [{ audit_id: "aud-2027", name: "ISO 27001 surveillance audit 2027",
    framework_id: "ISO27001", period_start: "2026-01-01", period_end: "2026-12-31", auditor_firm: "Halden & Pryce LLP", status: "open" }] };
  if (route === "/assurance/coverage") return techniques();
  if (route === "/assurance/soa") return { rows: controlsFor("ISO27001").map((c) => ({ control: c.ref, summary: c.title, applicable: "Yes",
    status: c.state, justification: "Applicable by default; confirm in REXDR." })) };
  if (route.startsWith("/assurance/reports") || route.startsWith("/assurance/oscal"))
    return new Blob(["REXDR demo workspace: reports are generated by the live assurance service."], { type: "text/plain" });

  // -- Vault ------------------------------------------------------------------
  if (route === "/vault/stats") return { tenant_records: 48211, chain_length: 48211, head_hash: hex(64, 777),
    head_recorded: ago(2), by_kind: [["control_test", 21840], ["platform_audit", 9122], ["validation_run", 6410], ["detection", 4980],
      ["attestation", 2116], ["approval", 1702], ["case_file", 1144], ["risk_change", 897]].map(([kind, count]) => ({ kind, count })),
    last_checkpoint: { seq: 48190, created_at: ago(38), key_id: "9f3a71c2b8e04d16" } };
  if (route === "/vault/evidence") return { evidence: evidence(Number(params.limit) || 40) };
  if (route === "/vault/verify") return { intact: true, checked: 48211, head_hash: hex(64, 777), chain_length: 48211,
    checkpoints_checked: 806, checkpoints_failed: [], verified_at: NOW.toISOString(), key_id: "9f3a71c2b8e04d16" };
  if (route === "/vault/checkpoints") return method === "POST" ? { seq: 48211, created_at: NOW.toISOString() } :
    { key_id: "9f3a71c2b8e04d16", checkpoints: Array.from({ length: 8 }, (_, i) => ({ checkpoint_id: `cp-${i}`, seq: 48190 - i * 61,
      record_hash: hex(64, 300 + i), created_at: ago(38 + i * 60), key_id: "9f3a71c2b8e04d16", signature: hex(86, 400 + i), reason: "scheduled" })) };

  // -- Response ---------------------------------------------------------------
  if (route === "/response/approvals" && method === "GET") return { approvals: state.approvals.filter((a) => !params.status || a.status === params.status) };
  const decide = route.match(/^\/response\/approvals\/([^/]+)\/(approve|reject)$/);
  if (decide) {
    const a = state.approvals.find((x) => x.approval_id === decide[1]);
    Object.assign(a, decide[2] === "approve"
      ? { status: "executed", decided_by: "a.morgan", decided_at: NOW.toISOString(), executed_at: NOW.toISOString(),
          decision_note: body.note, result: `${a.action_type.replaceAll("_", " ")} completed for '${a.entity_id}'.` }
      : { status: "rejected", decided_by: "a.morgan", decided_at: NOW.toISOString(), decision_note: body.note });
    return a;
  }
  if (route.match(/^\/response\/actions\/[^/]+\/rollback$/)) {
    const a = state.approvals.find((x) => x.approval_id === route.split("/")[3]);
    a.status = "rolled_back";
    return { rolled_back: true, result: `AD account '${a.entity_id}' re-enabled via Identity engine.` };
  }
  if (route === "/response/cases") return { cases: cases(), count: CASES.length };
  if (route.startsWith("/response/cases/") && method === "GET") {
    const c = cases().find((x) => x.case_id === route.split("/").pop());
    return { ...c, approvals: state.approvals.filter((a) => a.case_id === c.case_id),
      notes: c.case_id === "case-1042" ? [{ note_id: "n1", author: "m.reyes", created_at: ago(120),
        body: "svc_backup requested RC4 tickets for 11 SPNs within 40 seconds from FIN-WS-118 - not its normal host. Treating as credential theft.", attachments: [] }] : [],
      timeline: [["response-engine", "case_opened", "Case opened; critical SLA due"], ["response-engine", "approval_requested", "Approval requested to disable ad account 'svc_backup'"],
        ["m.reyes", "owner_changed", "Owner set to m.reyes"], ["m.reyes", "status_changed", "Status open → investigating"], ["m.reyes", "note_added", "svc_backup requested RC4 tickets for 11 SPNs…"]]
        .map(([actor, kind, summary], i) => ({ event_id: `t${i}`, actor, kind, summary, ts: ago(180 - i * 15) })) };
  }
  if (route.startsWith("/response/cases/")) return { ok: true, status: body.status, owner: body.owner };

  // -- Validation, intel, cloud, AI, integrations ----------------------------
  if (route === "/validation/tests") return { emulation_enabled: true, require_signed: true, lab_hosts: ["client", "dc", "resolver", "server", "sink"],
    tests: catalog.detections.filter((d) => !["cloud_sources", "intel"].includes(d.engine)).map((d, i) => ({ id: `VT-${d.code}`, detection_code: d.code,
      technique: d.technique, method: d.engine === "siem" ? "replay" : ["LC-002", "AD-003"].includes(d.code) ? "operator" : "emulation",
      description: d.title, signed: true, touches_hosts: d.engine !== "siem",
      last: { status: seeded(hash(d.code))() < 0.8 ? "passed" : "failed", finished_at: ago(60 * 24 * (i % 9) + 30), detection_latency_s: 12 + (i * 7) % 90 } })) };
  if (route === "/validation/runs" && method === "POST") return { queued: body.test_ids.map((t) => ({ test_id: t })), blocked: [] };
  if (route === "/intel/feeds") return { feeds: [["abuse.ch Feodo Tracker", 482], ["abuse.ch URLhaus", 18710], ["MISP", 3204], ["OpenCTI", 1188]]
    .map(([name, indicators], i) => ({ name, enabled: true, indicators, last_success: ago(25 + i * 9), last_error: null })) };
  if (route === "/intel/indicators") return { total: 23584, indicators: ["185.243.115.84", "update-cdn.zip", "193.42.33.19", "login-secure-portal.top", "45.137.21.9"]
    .map((value, i) => ({ value, type: value.match(/^\d/) ? "ip" : "domain", source: ["abuse.ch Feodo Tracker", "MISP", "OpenCTI"][i % 3],
      confidence: 90 - i * 5, tags: ["botnet-c2", "phishing", "qakbot"][i % 3], last_seen: ago(i * 40 + 10) })) };
  if (route === "/cloud-sources/sources") return { sources: [["entra_id", true, ago(4)], ["aws_cloudtrail", true, ago(6)],
    ["suricata", true, ago(1)], ["zeek_conn", false, null], ["kubernetes", true, ago(2)]].map(([source, configured, last_success]) =>
    ({ source, configured, last_success, records: configured ? 10000 + source.length * 731 : 0 })) };
  if (route === "/cloud-sources/posture") return { entra_mfa_registered_pct: 96.4, entra_users: 412, cloudtrail_multi_region_logging: true, k8s_audit_receiving: true };
  if (route === "/ai/status") return { configured: true, provider: "ollama", model: "llama3.1", self_hosted: true };
  if (route === "/ai/auditor-simulator") {
    const weak = controlsFor(body.framework || "ISO27001").filter((c) => ["failing", "at_risk"].includes(c.state)).slice(0, 7);
    return { framework: body.framework, mode: "ai+rules", findings: [], rejected: [{ finding: "Backups are not encrypted", rejected_because: "unknown ids ['ISO27001:A.8.13-backup']" }],
      ai_findings: weak.map((c) => ({ severity: c.state === "failing" ? "major" : "minor", control: c.uid,
        finding: c.state === "failing" ? `${c.ref} ${c.title}. ${c.reason.replace("Failing: ", "Continuous testing shows the control is not operating: ")}.`
          : `${c.ref} ${c.title}. Evidence for this control has lapsed.`,
        auditor_would_ask_for: c.state === "failing" ? "Remediation evidence and a dated corrective action plan." : "The current attestation and reviewer sign-off.",
        citations: [c.uid] })) };
  }
  if (route === "/ai/ask") return { question: body.question, sql: "SELECT severity, COUNT(*) AS detections\nFROM detections\nWHERE status = 'open'\nGROUP BY severity\nORDER BY detections DESC\nLIMIT 500",
    columns: ["severity", "detections"], rows: [{ severity: "high", detections: "5" }, { severity: "critical", detections: "2" }, { severity: "medium", detections: "1" }],
    row_count: 3, note: "Read-only query over a point-in-time snapshot." };
  if (route === "/integrations/channels") return { channels: [
    { channel_id: "ch-1", name: "SOC on-call (Teams)", type: "teams", events: ["approval.requested", "control.failed"], min_severity: "high", enabled: true, config: { url: "••••8a2f" } },
    { channel_id: "ch-2", name: "GRC ServiceNow", type: "servicenow", events: ["control.failed", "exception.expired", "attestation.due"], min_severity: "medium", enabled: true, config: { instance_url: "https://northwind.service-now.com" } },
    { channel_id: "ch-3", name: "Evidence anchor webhook", type: "webhook", events: ["vault.checkpoint"], min_severity: "info", enabled: true, config: { url: "••••/anchor", secret: "••••9c1d" } }] };
  if (route === "/integrations/deliveries") return { deliveries: Array.from({ length: 8 }, (_, i) => ({ delivery_id: `d${i}`,
    channel_id: `ch-${(i % 3) + 1}`, event: ["vault.checkpoint", "control.failed", "approval.requested"][i % 3], ts: ago(i * 23 + 3), attempts: 1, status: "delivered" })) };

  // -- v1 engine endpoints used by the detection views ------------------------
  const engineName = route.split("/")[1]?.replace("-", "_");
  if (route.endsWith("/health")) return { status: "healthy", engine: engineName, version: "2.0.0", db_healthy: true,
    stats: { open_detections: detections(engineName).length, critical_detections: detections(engineName).filter((d) => d.severity === "critical").length } };
  if (route.endsWith("/detections")) return { engine: engineName, detections: detections(engineName), count: detections(engineName).length };
  if (route.endsWith("/stats")) return { engine: engineName, stats: { open_detections: detections(engineName).length } };
  if (route === "/siem/chains") return { chains: [{ chain_id: "chain-88a", severity: "critical", title: "Kerberoasting followed by anomalous authentication",
    entity_id: "svc_backup", created_at: ago(18), is_active: true, contributing_engines: '["identity","network_flow"]',
    detection_codes: '["AD-001","AD-003"]', mitre_techniques: '["T1558.003","T1078"]', narrative: "svc_backup requested RC4 service tickets for 11 SPNs, then authenticated from FIN-WS-118, a host it has never used." }], count: 1 };
  if (route === "/siem/ai/status") return { configured: true };
  if (route.match(/\/(events|flows|queries|assets|vulnerabilities|entities|computers|actions|rules|playbooks)$/)) {
    const key = route.split("/").pop();
    return { [key]: [], count: 0, rule_count: 6, playbooks: [] };
  }
  return { ok: true };
}
