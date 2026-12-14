/**
 * rexdr - Frontend
 * lib/api.js - Unified API client for all eight engines
 *
 * Author  : Rayyan Umair
 * Date    : 2026-06-20
 * Updated : 2026-07-03 - fetchAllDetections now excludes both `response`
 *           (no /detections endpoint) and `siem` (exposes chains/sigma
 *           matches instead of /detections). Previously only `response`
 *           was excluded, so the aggregate call threw a TypeError on
 *           siem.detections() and silently returned nothing for every
 *           engine after it in iteration order.
 * Updated : 2026-08-01 - Added updateDetection() to every engine that owns
 *           a detections table. Marking one false_positive is how an analyst
 *           clears benign noise - stats and list endpoints already filter on
 *           status = 'open', so a triaged detection drops out of every tally,
 *           the alert badge and the risk board while staying on record.
 *           Deliberately absent from siem and response, which have no
 *           detections of their own.
 * Updated : 2026-12-13 - The setup wizard's client.
 * Updated : 2026-12-08 - REXDR v2. Session-aware requests (cookies, CSRF
 *           header, sign-out on 401, error detail surfaced), the demo
 *           workspace switch, and clients for the eight v2 services.
 * Purpose : Single client for talking to every REXDR engine API. Routes
 *           through the Nginx gateway in production so the browser only
 *           ever talks to one origin. In local dev, Vite's proxy or
 *           direct engine ports can be used via VITE_API_BASE.
 *           No component calls fetch() directly - everything goes
 *           through this module so request shape stays consistent.
 *
 * --- Part of the REXDR platform. ---
 */

import { demoResponse, isDemo } from "./demo";

const BASE = import.meta.env.VITE_API_BASE || "/api";

/** Raised for any non-2xx answer; carries the HTTP status and the server's explanation. */
export class ApiError extends Error {
  constructor(status, detail) {
    const text = typeof detail === "string" ? detail : detail?.message || (detail && JSON.stringify(detail));
    super(text || `Request failed (${status})`);
    this.status = status;
    this.fields = (detail && typeof detail === "object" && detail.fields) || {};   // per-field reasons (422)
  }
}

/**
 * Every REXDR call goes through here. Same-origin cookies carry the session;
 * writes add the X-REXDR-Client header the gateway requires for cookie
 * sessions (CSRF defence). A 401 means the session ended, so the app is told
 * to show sign-in. In the demo workspace, calls are answered from demo.js.
 */
async function request(path, options = {}) {
  if (isDemo()) return demoResponse(path, options);
  const method = (options.method || "GET").toUpperCase();
  const headers = { ...(options.body && !(options.body instanceof FormData) ? { "Content-Type": "application/json" } : {}),
                    ...(method !== "GET" ? { "X-REXDR-Client": "web" } : {}), ...(options.headers || {}) };
  const res = await fetch(`${BASE}${path}`, { credentials: "same-origin", ...options, headers });
  if (res.status === 401 && !path.startsWith("/gateway/auth/login")) {
    window.dispatchEvent(new CustomEvent("rexdr:signed-out"));
  }
  if (!res.ok) {
    let detail = res.statusText;
    try { detail = (await res.json()).detail || detail; } catch { /* body was not JSON */ }
    throw new ApiError(res.status, detail);
  }
  const type = res.headers.get("Content-Type") || "";
  if (type.includes("application/json")) return res.json();
  // An HTML answer means the request never reached a REXDR service (a dev
  // server or a misrouted proxy returned its index page). Treat it as an outage.
  if (type.includes("text/html")) {
    throw new ApiError(503, "The REXDR gateway is not reachable from this page.");
  }
  return res.blob();
}

const json = (body) => ({ method: "POST", body: JSON.stringify(body ?? {}) });
const qs = (params) => {
  const entries = Object.entries(params || {}).filter(([, v]) => v !== undefined && v !== null && v !== "");
  return entries.length ? `?${new URLSearchParams(entries)}` : "";
};

/** Save a Blob answer (PDF, ZIP, CSV) with a given filename. */
export function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement("a"), { href: url, download: filename });
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

// -- Windows Event Intelligence ----------------------------------------------
export const windowsEvent = {
  health:     () => request("/windows-event/health"),
  events:     (limit = 100) => request(`/windows-event/events?limit=${limit}`),
  detections: (limit = 50, severity) =>
    request(`/windows-event/detections?limit=${limit}${severity ? `&severity=${severity}` : ""}`),
  updateDetection: (detectionId, status) =>
    request(`/windows-event/detections/${detectionId}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
  stats:      () => request("/windows-event/stats"),
};

// -- Network Flow Intelligence ------------------------------------------------
export const networkFlow = {
  health:     () => request("/network-flow/health"),
  flows:      (limit = 100) => request(`/network-flow/flows?limit=${limit}`),
  detections: (limit = 50, severity) =>
    request(`/network-flow/detections?limit=${limit}${severity ? `&severity=${severity}` : ""}`),
  updateDetection: (detectionId, status) =>
    request(`/network-flow/detections/${detectionId}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
  stats:      () => request("/network-flow/stats"),
};

// -- SIEM Correlation ----------------------------------------------------------
export const siem = {
  health: () => request("/siem/health"),
  chains: (limit = 50, activeOnly = false) =>
    request(`/siem/chains?limit=${limit}&active_only=${activeOnly}`),
  chain:  (chainId) => request(`/siem/chains/${chainId}`),
  rules:  () => request("/siem/rules"),
  stats:  () => request("/siem/stats"),
  ask:    (context, question) =>
    request("/siem/ai/ask", {
      method: "POST",
      body: JSON.stringify({ context, question }),
    }),
  aiStatus: () => request("/siem/ai/status"),
};

// -- DNS Behavioral Intelligence -----------------------------------------------
export const dns = {
  health:     () => request("/dns/health"),
  queries:    (limit = 100) => request(`/dns/queries?limit=${limit}`),
  detections: (limit = 50, severity) =>
    request(`/dns/detections?limit=${limit}${severity ? `&severity=${severity}` : ""}`),
  updateDetection: (detectionId, status) =>
    request(`/dns/detections/${detectionId}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
  stats:      () => request("/dns/stats"),
};

// -- Active Directory Intelligence ---------------------------------------------
export const identity = {
  health:     () => request("/identity/health"),
  detections: (limit = 50, severity) =>
    request(`/identity/detections?limit=${limit}${severity ? `&severity=${severity}` : ""}`),
  updateDetection: (detectionId, status) =>
    request(`/identity/detections/${detectionId}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
  stats:      () => request("/identity/stats"),
  entities:   (limit = 200) => request(`/identity/entities?limit=${limit}`),
  computers:  (limit = 500) => request(`/identity/computers?limit=${limit}`),
};

// -- Incident Response Orchestration -------------------------------------------
export const response = {
  health:    () => request("/response/health"),
  cases:     (limit = 50) => request(`/response/cases?limit=${limit}`),
  case:      (caseId) => request(`/response/cases/${caseId}`),
  closeCase: (caseId, resolution) =>
    request(`/response/cases/${caseId}/close`, {
      method: "POST",
      body: JSON.stringify({ resolution }),
    }),
  actions:   (limit = 100) => request(`/response/actions?limit=${limit}`),
  playbooks: () => request("/response/playbooks"),
  stats:     () => request("/response/stats"),
};

// -- Network Discovery ----------------------------------------------------------
export const assetDiscovery = {
  health:     () => request("/asset-discovery/health"),
  assets:     () => request("/asset-discovery/assets"),
  asset:      (ip) => request(`/asset-discovery/assets/${ip}`),
  detections: (limit = 50, severity) =>
    request(`/asset-discovery/detections?limit=${limit}${severity ? `&severity=${severity}` : ""}`),
  updateDetection: (detectionId, status) =>
    request(`/asset-discovery/detections/${detectionId}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
  stats:      () => request("/asset-discovery/stats"),
};

// -- Vulnerability Intelligence ---------------------------------------------------
export const vulnerability = {
  health:           () => request("/vulnerability/health"),
  vulnerabilities:  (limit = 200) => request(`/vulnerability/vulnerabilities?limit=${limit}`),
  assetVulns:       (ip) => request(`/vulnerability/vulnerabilities/${ip}`),
  detections:       (limit = 50, severity) =>
    request(`/vulnerability/detections?limit=${limit}${severity ? `&severity=${severity}` : ""}`),
  updateDetection:  (detectionId, status) =>
    request(`/vulnerability/detections/${detectionId}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
  stats:            () => request("/vulnerability/stats"),
};

// -- Engine registry for generic / aggregate calls -----------------------------
export const ENGINE_CLIENTS = {
  windows_event:    windowsEvent,
  network_flow:     networkFlow,
  siem:             siem,
  dns:              dns,
  identity:         identity,
  response:         response,
  asset_discovery:  assetDiscovery,
  vulnerability:    vulnerability,
};

export async function fetchAllEngineHealth() {
  const entries = Object.entries(ENGINE_CLIENTS);
  const results = await Promise.allSettled(
    entries.map(([, client]) => client.health())
  );

  return entries.reduce((acc, [engineId], i) => {
    const result = results[i];
    acc[engineId] = result.status === "fulfilled"
      ? result.value
      : { status: "unreachable", engine: engineId };
    return acc;
  }, {});
}

export async function fetchAllDetections(limit = 30) {
  const entries = Object.entries(ENGINE_CLIENTS).filter(
    ([id]) => !["response", "siem"].includes(id) // neither has a /detections endpoint - siem exposes chains/sigma matches instead
  );

  const results = await Promise.allSettled(
    entries.map(([, client]) => client.detections(limit))
  );

  let combined = [];
  results.forEach((result) => {
    if (result.status === "fulfilled") {
      combined = combined.concat(result.value.detections || []);
    }
  });

  return combined.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
}

// ============================================================================
// REXDR v2 control plane
// ============================================================================

export const gateway = {
  login:        (body) => request("/gateway/auth/login", json(body)),
  logout:       () => request("/gateway/auth/logout", json({})),
  me:           () => request("/gateway/auth/me"),
  changePassword: (body) => request("/gateway/auth/password", json(body)),
  totpSetup:    () => request("/gateway/auth/totp/setup", json({})),
  totpEnable:   (code) => request("/gateway/auth/totp/enable", json({ code })),
  ssoStatus:    () => request("/gateway/sso/status"),
  users:        () => request("/gateway/users"),
  createUser:   (body) => request("/gateway/users", json(body)),
  updateUser:   (id, body) => request(`/gateway/users/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  resetPassword:(id) => request(`/gateway/users/${id}/reset-password`, json({})),
  inviteAuditor:(body) => request("/gateway/auditors", json(body)),
  tenants:      () => request("/gateway/tenants"),
  auditLog:     (limit = 200) => request(`/gateway/audit-log?limit=${limit}`),
  fleet:        () => request("/gateway/fleet"),
};

export const assurance = {
  frameworks:   () => request("/assurance/frameworks"),
  controls:     (framework, state, q) => request(`/assurance/controls${qs({ framework, state, q })}`),
  control:      (uid) => request(`/assurance/controls/${encodeURIComponent(uid)}`),
  posture:      () => request("/assurance/posture"),
  trend:        (framework, days = 90) => request(`/assurance/posture/trend${qs({ framework, days })}`),
  asOf:         (at, framework, includeLate) => request(`/assurance/posture/as-of${qs({ at, framework, include_late: includeLate })}`),
  tests:        (kind) => request(`/assurance/tests${qs({ kind })}`),
  test:         (id) => request(`/assurance/tests/${id}`),
  runTest:      (id) => request(`/assurance/tests/${id}/run`, json({})),
  attestations: () => request("/assurance/attestations"),
  submitAttestation: (id, formData) => request(`/assurance/attestations/${id}/submit`, { method: "POST", body: formData }),
  reviewSubmission: (sid, approve) => request(`/assurance/attestations/submissions/${sid}/review?approve=${approve}`, json({})),
  exceptions:   () => request("/assurance/exceptions"),
  createException: (body) => request("/assurance/exceptions", json(body)),
  revokeException: (id) => request(`/assurance/exceptions/${id}/revoke`, json({})),
  policies:     () => request("/assurance/policies"),
  createPolicy: (body) => request("/assurance/policies", json(body)),
  assets:       () => request("/assurance/assets"),
  setAsset:     (id, body) => request(`/assurance/assets/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify(body) }),
  risks:        () => request("/assurance/risks"),
  risk:         (id) => request(`/assurance/risks/${id}`),
  createRisk:   (body) => request("/assurance/risks", json(body)),
  updateRisk:   (id, body) => request(`/assurance/risks/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  soa:          () => request("/assurance/soa"),
  setApplicability: (uid, body) => request(`/assurance/applicability/${encodeURIComponent(uid)}`, { method: "PUT", body: JSON.stringify(body) }),
  audits:       () => request("/assurance/audits"),
  createAudit:  (body) => request("/assurance/audits", json(body)),
  coverage:     () => request("/assurance/coverage"),
  evidencePack: (body) => request("/assurance/reports/evidence-pack", json(body)),
  executive:    () => request("/assurance/reports/executive", json({})),
  soaFile:      (fmt) => request(`/assurance/reports/soa.${fmt}`),
  oscalResults: (framework) => request(`/assurance/oscal/assessment-results${qs({ framework })}`),
  oscalPoam:    () => request("/assurance/oscal/poam"),
};

export const vault = {
  stats:       () => request("/vault/stats"),
  evidence:    (params) => request(`/vault/evidence${qs(params)}`),
  record:      (id) => request(`/vault/evidence/${id}`),
  verify:      () => request("/vault/verify"),
  checkpoints: () => request("/vault/checkpoints"),
  checkpoint:  () => request("/vault/checkpoints?reason=manual", json({})),
  publicKey:   () => request("/vault/public-key"),
};

export const approvals = {
  list:     (status) => request(`/response/approvals${qs({ status })}`),
  request:  (body) => request("/response/approvals", json(body)),
  approve:  (id, note) => request(`/response/approvals/${id}/approve`, json({ note })),
  reject:   (id, note) => request(`/response/approvals/${id}/reject`, json({ note })),
  rollback: (id) => request(`/response/actions/${id}/rollback`, json({})),
  updateCase: (id, body) => request(`/response/cases/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  addNote:  (id, body) => request(`/response/cases/${id}/notes`, json({ body })),
};

export const validation = {
  tests: () => request("/validation/tests"),
  runs:  () => request("/validation/runs"),
  run:   (testIds, confirmLab) => request("/validation/runs", json({ test_ids: testIds, confirm_lab: confirmLab })),
};

export const intel = {
  feeds:      () => request("/intel/feeds"),
  indicators: (q) => request(`/intel/indicators${qs({ q, limit: 100 })}`),
  add:        (body) => request("/intel/indicators", json(body)),
  hunt:       () => request("/intel/hunt?retro=true", json({})),
  detections: () => request("/intel/detections"),
};

export const cloud = {
  sources:    () => request("/cloud-sources/sources"),
  posture:    () => request("/cloud-sources/posture"),
  detections: () => request("/cloud-sources/detections"),
};

export const ai = {
  status:    () => request("/ai/status"),
  ask:       (question) => request("/ai/ask", json({ question })),
  explain:   (kind, record) => request("/ai/explain", json({ kind, record })),
  simulator: (framework) => request("/ai/auditor-simulator", json({ framework })),
  draftReport: (caseId) => request(`/ai/draft/incident-report/${caseId}`, json({})),
};

export const integrations = {
  channels:   () => request("/integrations/channels"),
  create:     (body) => request("/integrations/channels", json(body)),
  toggle:     (id, enabled) => request(`/integrations/channels/${id}?enabled=${enabled}`, { method: "PATCH" }),
  remove:     (id) => request(`/integrations/channels/${id}`, { method: "DELETE" }),
  test:       (id) => request(`/integrations/channels/${id}/test`, json({})),
  deliveries: () => request("/integrations/deliveries"),
};

export const setup = {
  state:      () => request("/setup/state"),
  save:       (section, body) => request(`/setup/sections/${section}`, { method: "PUT", body: JSON.stringify(body) }),
  test:       (section, body) => request(`/setup/sections/${section}/test`, json(body)),
  apply:      () => request("/setup/apply", json({})),
  discard:    () => request("/setup/discard", json({})),
  interfaces: () => request("/setup/interfaces"),
  services:   () => request("/setup/services"),
  token:      () => request("/setup/token", json({})),
};
