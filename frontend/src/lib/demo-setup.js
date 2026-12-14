/**
 * rexdr - Frontend
 * lib/demo-setup.js - The setup wizard in the demo workspace
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-13
 * Purpose : Answers the setup service's routes for the fictional demo
 *           organisation, so the wizard can be walked through without a
 *           deployment. The fields come from the real registry
 *           (demo-setup.json, generated from rexdr_core.site_settings by
 *           scripts/build_demo_catalog.py). Saves, tests and Apply run in
 *           memory: tests return believable results, Apply "restarts" the
 *           services that read what changed, and nothing leaves the page.
 *           Status rules mirror engines/setup/main.py.
 *
 * --- Part of the REXDR platform. ---
 */

import registry from "./demo-setup.json";

const FIELDS = Object.fromEntries(registry.sections.flatMap((s) => s.fields.map((f) => [f.id, { ...f, section: s.id }])));
const SECTION_SERVICES = {
  organisation: ["assurance", "gateway", "integrations"], zones: ["network_flow", "dns", "asset_discovery", "assurance", "siem", "entity_store"],
  capture: ["network_flow", "dns"], windows: ["windows_event", "identity", "asset_discovery", "vulnerability"],
  discovery: ["asset_discovery"], cloud: ["cloud_sources"], intel: ["intel", "vulnerability"], sso: ["gateway"], validation: ["validation"],
  ai: ["ai_gateway", "siem", "assurance", "response", "gateway", "intel", "cloud_sources", "integrations", "vulnerability",
       "windows_event", "identity", "network_flow", "dns", "asset_discovery", "entity_store", "validation", "vault", "sample_world"],
};
const ago = (days) => new Date(Date.now() - days * 864e5).toISOString();
const SECRET = Symbol("set");

const applied = {
  values: {
    organisation_name: "Northwind Credit Union", currency: "USD", frameworks: ["ISO27001", "CSF"], public_url: "https://rexdr.northwind.example",
    capture_interface: "ens192", ad_domain: "corp.northwind.example", winrm_username: "CORP\\svc-rexdr", winrm_password: SECRET,
    winrm_https: true, ldaps: true, scan_interval_minutes: 60, scan_speed: "T3",
    entra_tenant_id: "5f1c2c9e-8a41-4d3b-9a0e-2d6b7c1e4f10", entra_client_id: "b7d9e2a4-3c61-4f8e-a1d2-9e0c5b7a6f31", entra_client_secret: SECRET,
    aws_enabled: true, aws_regions: ["ca-central-1", "us-east-1"], aws_access_key_id: "AKIA4NWCU7EXAMPLE", aws_secret_access_key: SECRET,
    k8s_webhook_token: SECRET, nvd_api_key: SECRET, abusech_auth_key: SECRET, misp_url: "https://misp.cu-isac.example", misp_api_key: SECRET,
    ai_provider: "ollama", ai_base_url: "http://ai01.corp.northwind.example:11434", ai_model: "llama3.1",
    oidc_enabled: true, oidc_issuer: "https://login.microsoftonline.com/5f1c2c9e-8a41-4d3b-9a0e-2d6b7c1e4f10/v2.0",
    oidc_client_id: "0c8e4b2d-1f6a-4c39-8e7d-5a2b9c0d1e43", oidc_client_secret: SECRET, oidc_role_claim: "groups",
    oidc_role_map: { "SEC-REXDR-Admins": "admin", "SEC-Responders": "responder", "SEC-Analysts": "analyst", "GRC-Team": "grc", "Internal-Audit": "auditor" },
    oidc_default_role: "viewer", emulation_enabled: false,
  },
  zones: [
    { zone_id: "servers", display_name: "Data centre servers", cidr: "10.10.1.0/24", kind: "servers" },
    { zone_id: "core_banking", display_name: "Core banking", cidr: "10.10.5.0/24", kind: "servers" },
    { zone_id: "staff", display_name: "Branch and head-office staff", cidr: "10.20.0.0/16", kind: "staff" },
    { zone_id: "dmz", display_name: "Online banking DMZ", cidr: "172.16.10.0/24", kind: "dmz" },
    { zone_id: "guest", display_name: "Branch guest Wi-Fi", cidr: "192.168.100.0/22", kind: "guest" },
  ],
  targets: [
    { name: "NWCU-DC01", ip: "10.10.1.10", role: "domain_controller" }, { name: "NWCU-DC02", ip: "10.10.1.11", role: "domain_controller" },
    { name: "NWCU-FS01", ip: "10.10.1.20", role: "server" }, { name: "NWCU-SQL01", ip: "10.10.5.30", role: "server" },
    { name: "NWCU-EXCH01", ip: "10.10.1.40", role: "server" },
  ],
  tests: {}, skipped: ["validation"], applied_at: ago(9), applied_by: "a.morgan", version: 4,
};
for (const [id, summary] of [["zones", "5 zones, no overlaps."], ["capture", "ens192 is seeing 18,420 packets a second."],
  ["windows", "5 of 5 servers answered; the directory accepted the account."], ["cloud", "Entra ID, CloudTrail (2 regions) and the Kubernetes token check out."],
  ["intel", "NVD, abuse.ch and MISP answered."], ["ai", "llama3.1 answered."], ["sso", "The issuer's discovery document is valid."]]) {
  applied.tests[id] = { ok: true, summary, at: ago(9), by: "a.morgan", hash: "applied" };
}
let draft = null;
let restartedAt = 0;
let restarting = [];

const clone = (x) => JSON.parse(JSON.stringify(x, (k, v) => (v === SECRET ? "__set__" : v)), (k, v) => (v === "__set__" ? SECRET : v));
const view = () => ({
  values: { ...applied.values, ...(draft?.values || {}) }, zones: draft?.zones || applied.zones, targets: draft?.targets || applied.targets,
  tests: { ...applied.tests, ...(draft?.tests || {}) }, skipped: draft?.skipped || applied.skipped,
});
const shown = (f, values) => !f.show_if || (f.show_if.in ? f.show_if.in.includes(values[f.show_if.field]) : !!values[f.show_if.field]);
const empty = (v) => v === undefined || v === null || v === "" || (Array.isArray(v) && !v.length);
const sectionHash = (s, v) => JSON.stringify([s.fields.map((f) => (f.type === "secret" ? !empty(v.values[f.id]) : v.values[f.id])),
  s.kind === "zones" ? v.zones : null, s.kind === "targets" ? v.targets : null]);

function status(v) {
  const out = {};
  for (const s of registry.sections) {
    if (s.kind === "review") continue;
    let test = v.tests[s.id];
    if (test && test.hash !== "applied" && test.hash !== sectionHash(s, v)) test = null;
    if (test && test.hash === "applied" && draft?.touched?.includes(s.id)) test = null;
    const missing = s.fields.filter((f) => shown(f, v.values) && f.required && empty(v.values[f.id])).length
      + (s.kind === "zones" && !v.zones.length) + (s.kind === "targets" && !v.targets.length);
    const inUse = s.fields.some((f) => ![undefined, null, "", false].includes(v.values[f.id]) && !(Array.isArray(v.values[f.id]) && !v.values[f.id].length)
      && JSON.stringify(v.values[f.id]) !== JSON.stringify(f.default));
    out[s.id] = v.skipped.includes(s.id) ? "skipped" : s.optional && !inUse ? "optional" : missing ? "missing"
      : test?.ok ? "tested" : test ? "failed" : "complete";
  }
  return out;
}

function state() {
  const v = view();
  const st = status(v);
  const requiredDone = registry.sections.filter((s) => s.kind !== "review" && !s.optional).every((s) => ["tested", "complete", "failed"].includes(st[s.id]));
  const values = Object.fromEntries(Object.entries(v.values).map(([k, x]) => [k, FIELDS[k]?.type === "secret" ? { set: !empty(x) } : x]));
  for (const f of Object.values(FIELDS)) if (f.type === "secret" && !(f.id in values)) values[f.id] = { set: false };
  return { ...clone(registry), values, sources: Object.fromEntries(Object.keys(v.values).map((k) => [k, draft?.values && k in draft.values ? "draft" : "applied"])),
    zones: v.zones, targets: v.targets, tests: v.tests, status: st,
    pending: !!draft && (Object.keys(draft.values).length > 0 || !!draft.zones || !!draft.targets || !!draft.skipped), applied_at: applied.applied_at,
    applied_by: applied.applied_by, completed: requiredDone, ready_to_apply: requiredDone };
}

function fail(fields, message = "Some entries need fixing.") {
  throw Object.assign(new Error(message), { status: 422, fields });
}

const CIDR = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d|[12]\d|3[0-2])$/;
const IP = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const octets = (m) => m.slice(1, 5).every((o) => Number(o) <= 255);

function validate(sid, body) {
  const problems = {};
  for (const [fid, value] of Object.entries(body.values || {})) {
    const f = FIELDS[fid];
    if (!f || f.section !== sid) fail({}, `Not part of this step: ${fid}.`);
    if (empty(value)) continue;
    if (f.type === "url" && !/^https?:\/\/[^\s/]+/.test(value)) problems[fid] = "Enter a full address starting with https://.";
    else if (f.type === "url" && value.startsWith("http://") && !["ai_base_url", "misp_url", "opencti_url"].includes(fid)) problems[fid] = "Use https:// for this address.";
    if (f.type === "number" && (!Number.isInteger(Number(value)) || (f.min && value < f.min) || (f.max && value > f.max))) problems[fid] = `Enter a whole number from ${f.min} to ${f.max}.`;
  }
  (body.zones || []).forEach((z, i) => {
    const m = CIDR.exec((z.cidr || "").trim());
    if (!/^[a-z0-9_]{2,40}$/.test(z.zone_id || "")) problems[`zone-${i}`] = `Row ${i + 1}: the id uses lower-case letters, digits and underscores.`;
    else if (!m || !octets(m)) problems[`zone-${i}`] = `Row ${i + 1}: ${z.cidr || "the range"} is not an address range such as 10.20.0.0/16.`;
  });
  (body.targets || []).forEach((t, i) => {
    const m = IP.exec((t.ip || "").trim());
    if (!t.name) problems[`target-${i}`] = `Row ${i + 1}: enter the server's name.`;
    else if (!m || !octets(m)) problems[`target-${i}`] = `Row ${i + 1}: ${t.ip || "the address"} is not an IP address.`;
  });
  if (Object.keys(problems).length) fail(problems);
}

function probe(sid, v) {
  const val = v.values;
  const check = (name, ok, detail) => ({ name, ok, detail });
  const out = (checks, okSummary, extra = {}) => ({ ok: checks.every((c) => c.ok), checks,
    summary: checks.every((c) => c.ok) ? okSummary : `${checks.filter((c) => !c.ok).length} of ${checks.length} checks failed.`, ...extra });
  switch (sid) {
    case "zones": return out([check("Zones", v.zones.length > 0, `${v.zones.length} zones, no overlaps.`)], `${v.zones.length} zones, no overlaps.`);
    case "capture": return out([check(`${val.capture_interface} (chosen)`, val.capture_interface === "ens192", val.capture_interface === "ens192"
      ? "18,420 packets a second, link up" : "0 packets a second, link up. No traffic: check the SPAN port or TAP is connected to this card and the switch session is active."),
      check("ens160", true, "212 packets a second, link up"), check("ens224", true, "0 packets a second, link down")],
      `${val.capture_interface} is seeing 18,420 packets a second.`);
    case "windows": return out([...v.targets.map((t) => check(t.name, true, `WinRM ${val.winrm_https ? "HTTPS" : "HTTP"}: read the Security log.`)),
      check("Directory", true, `LDAPS bind as ${val.winrm_username} on ${v.targets.find((t) => t.role === "domain_controller")?.name || "the domain controller"}.`)],
      `${v.targets.length} of ${v.targets.length} servers answered; the directory accepted the account.`);
    case "ai": {
      if (!val.ai_provider) return { ok: true, checks: [], summary: "AI features are off." };
      const models = { ollama: ["llama3.1", "llama3.1:70b", "qwen3:14b"], anthropic: ["claude-haiku-5-5", "claude-opus-5-5", "claude-sonnet-5-5"],
        openai: ["gpt-6-luna", "gpt-6.2-sol", "gpt-6.3-astra"], gemini: ["gemini-3.6-flash", "gemini-flash-latest"], groq: ["llama-3.3-70b-versatile", "openai/gpt-oss-120b"],
        openai_compatible: ["corp-llm-large", "corp-llm-small"] }[val.ai_provider] || [];
      const model = val.ai_model || { ollama: "llama3.1", anthropic: "claude-sonnet-5-5", openai: "gpt-6.2-sol", gemini: "gemini-flash-latest", groq: "llama-3.3-70b-versatile" }[val.ai_provider];
      const known = models.includes(model);
      return out([check("Model", known, known ? `${model} is available to this key.` : `${model || "No model"} is not in the ${models.length} models this key can use. Pick one from the list, or type the exact name.`),
        ...(known ? [check("Answer", true, `${model} answered.`)] : [])], `${model} answered.`, { models });
    }
    case "sso": return val.oidc_enabled ? out([check("Discovery document", true, "Issuer, authorisation and token endpoints found."),
      check("Client", true, "The client ID is registered with the issuer.")], "The issuer's discovery document is valid.")
      : { ok: true, checks: [], summary: "Single sign-on is off; people use REXDR passwords with MFA." };
    case "cloud": return out([check("Entra ID", true, "Token issued; 412 users and sign-in logs readable."),
      ...(val.aws_enabled ? [check("AWS CloudTrail", true, `${(val.aws_regions || []).length} regions logging; LookupEvents allowed.`)] : []),
      check("Kubernetes token", true, "48 characters.")], "Every filled-in cloud service checks out.");
    case "intel": return out([check("NVD", true, "Key accepted."), check("abuse.ch", true, "ThreatFox answered."),
      ...(val.misp_url ? [check("MISP", true, "Version 2.5 answered.")] : [])], "Every feed answered.");
    default: throw Object.assign(new Error("This step has no live test; it is checked when you save."), { status: 400 });
  }
}

export function setupAnswer(route, method, body) {
  const [, , head, sid, action] = route.split("/");
  if (head === "state") return state();
  if (head === "interfaces") {
    // counters advance like real cards: management ~212/s, the mirror port ~18,400/s, the spare none
    const t = Date.now() / 1000;
    const count = (base, rate) => Math.round(base + rate * t + Math.sin(t / 3) * rate * 0.04);
    return { capturing_on: "ens192", interfaces: [
      { name: "ens160", state: "up", mac: "00:50:56:8a:11:02", rx_packets: count(9120044, 212), promiscuous: false },
      { name: "ens192", state: "up", mac: "00:50:56:8a:11:03", rx_packets: count(2210488103, 18420), promiscuous: true },
      { name: "ens224", state: "down", mac: "00:50:56:8a:11:04", rx_packets: 0, promiscuous: false }] };
  }
  if (head === "token") return { token: Array.from(crypto.getRandomValues(new Uint8Array(36)), (b) => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[b & 63]).join("") };
  if (head === "services") {
    const settling = Date.now() - restartedAt < 9000;
    return { services: [...new Set(Object.values(SECTION_SERVICES).flat())].sort().map((service) =>
      ({ service, healthy: !(settling && restarting.includes(service) && Math.random() < 0.6) })) };
  }
  if (head === "discard") { draft = null; return state(); }
  if (head === "apply") {
    const v = view();
    const changed = Object.keys(draft?.values || {});
    const sections = [...new Set([...changed.map((k) => FIELDS[k].section), ...(draft?.zones ? ["zones"] : []), ...(draft?.targets ? ["windows"] : [])])];
    restarting = [...new Set(sections.flatMap((s) => SECTION_SERVICES[s] || []))].sort();
    Object.assign(applied, { values: v.values, zones: v.zones, targets: v.targets, tests: v.tests, skipped: v.skipped,
      applied_at: new Date().toISOString(), applied_by: "a.morgan", version: applied.version + 1 });
    draft = null; restartedAt = Date.now();
    return { applied: true, version: applied.version, changed, restarting };
  }
  if (head === "sections" && method === "PUT") {
    const section = registry.sections.find((s) => s.id === sid);
    draft = draft || { values: {}, touched: [] };
    const skipped = new Set(draft.skipped || applied.skipped);
    if (body.skipped) {
      if (!section.optional) fail({}, `${section.title} is required and cannot be skipped.`);
      skipped.add(sid);
    } else {
      validate(sid, body);
      for (const [k, x] of Object.entries(body.values || {})) if (!(FIELDS[k].type === "secret" && empty(x))) draft.values[k] = FIELDS[k].type === "secret" ? SECRET : x;
      for (const k of body.clear || []) draft.values[k] = "";
      if (body.zones) draft.zones = body.zones;
      if (body.targets) draft.targets = body.targets;
      skipped.delete(sid);
    }
    draft.skipped = [...skipped];
    draft.touched = [...new Set([...draft.touched, sid])];
    return state();
  }
  if (head === "sections" && action === "test") {
    const v = view();
    const merged = { ...v, values: { ...v.values }, zones: body.zones || v.zones, targets: body.targets || v.targets };
    for (const [k, x] of Object.entries(body.values || {})) if (!(FIELDS[k]?.type === "secret" && empty(x))) merged.values[k] = x;
    const outcome = probe(sid, merged);
    draft = draft || { values: {}, touched: [] };
    const section = registry.sections.find((s) => s.id === sid);
    draft.tests = { ...(draft.tests || {}), [sid]: { ok: outcome.ok, summary: outcome.summary, at: new Date().toISOString(), by: "a.morgan", hash: sectionHash(section, merged) } };
    return new Promise((resolve) => setTimeout(() => resolve(outcome), sid === "capture" ? 3000 : 900));
  }
  return { ok: true };
}
