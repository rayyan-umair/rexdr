/**
 * rexdr - Frontend
 * v2/pages/Setup.jsx - The setup wizard
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-13
 * Purpose : Everything an installer needs to connect REXDR to an
 *           organisation, as named fields instead of a .env file: the
 *           organisation and its frameworks, network zones, the capture
 *           card, Windows servers and the directory, discovery, cloud
 *           services, threat-intelligence feeds, the AI provider, single
 *           sign-on, where alerts and tickets go, and the validation lab.
 *
 *           The fields come from the setup service (one registry in
 *           rexdr_core.site_settings), so the page never drifts from what
 *           the services read. Each step saves to a draft and can be
 *           tested live against the real system before anything changes.
 *           Apply writes the settings, records the change in the evidence
 *           vault and restarts only the services that read what changed;
 *           this page then follows them until they are healthy again.
 *           Secrets are write-only: the page learns whether one is stored,
 *           never its value.
 *
 *           Only the provider's administrators reach it (gateway policy
 *           and the setup service both check).
 *
 * --- Part of the REXDR platform. ---
 */

import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { Check, CircleDashed, Copy, Eye, EyeOff, Minus, Plus, RefreshCw, Trash2, TriangleAlert, X } from "lucide-react";
import { integrations, setup } from "../../lib/api";
import { Channels } from "./Admin";
import { useSession } from "../session";
import { Async, ErrorNote, Modal, PageHeader, Panel, StatePill, Tag, since, useAsync, useToast } from "../ui";

// ---------------------------------------------------------------------------
// Steps
// ---------------------------------------------------------------------------

/** Alert channels live in the integrations service; the wizard shows them as a step of their own. */
const ALERTS = {
  id: "alerts", kind: "channels", title: "Alerts and tickets", optional: true, testable: false, fields: [],
  summary: "Where REXDR sends what needs a person: Microsoft Teams, Slack, email, Jira, ServiceNow, or any system that accepts a signed webhook (a SIEM or SOAR platform, for example).",
};
const GROUPS = [
  { title: "Required", ids: ["organisation", "zones", "capture", "windows", "discovery"] },
  { title: "Connections", ids: ["cloud", "intel", "ai", "sso", "alerts", "validation"] },
  { title: "Finish", ids: ["review"] },
];
const STATUS = {
  tested:   { pill: "passing", label: "Tested", Icon: Check },
  complete: { pill: "excepted", label: "Saved, not tested", Icon: Check },
  failed:   { pill: "failing", label: "Test failed", Icon: X },
  missing:  { pill: "at_risk", label: "To do", Icon: CircleDashed },
  optional: { pill: "not_assessed", label: "Optional", Icon: Minus },
  skipped:  { pill: "not_assessed", label: "Skipped", Icon: Minus },
};

/** The status chip for a step: neutral for steps not in use, coloured otherwise. */
function StepStatus({ status, section, live }) {
  if (live) return <StatePill state="passing" label="Live" />;
  if (!status || status === "optional" || status === "skipped") return <Tag>{STATUS[status]?.label || "Optional"}</Tag>;
  const label = status === "complete" && !section.testable ? "Saved" : STATUS[status].label;
  return <StatePill state={STATUS[status].pill} label={label} />;
}

const SERVICE_NAMES = { dns: "DNS", siem: "SIEM", ai_gateway: "AI gateway", windows_event: "Windows events",
  network_flow: "Network flow", asset_discovery: "Device discovery", entity_store: "Entity store", cloud_sources: "Cloud sources",
  sample_world: "Sample world" };
const serviceName = (s) => SERVICE_NAMES[s] || s[0].toUpperCase() + s.slice(1).replaceAll("_", " ");

const shown = (f, values) => !f.show_if || (f.show_if.in ? f.show_if.in.includes(values[f.show_if.field]) : !!values[f.show_if.field]);
const blank = (v) => v === undefined || v === null || v === "" || (Array.isArray(v) && !v.length);
const slug = (text) => text.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 40);

// ---------------------------------------------------------------------------
// Fields
// ---------------------------------------------------------------------------

function Switch({ id, checked, onChange, label }) {
  return (
    <button id={id} type="button" role="switch" aria-checked={!!checked} className="switch" onClick={() => onChange(!checked)}>
      <span className="switch-track"><span className="switch-thumb" /></span>
      <span>{label}</span>
    </button>
  );
}

function SecretInput({ field, stored, value, onChange, cleared, onClear, onUndoClear }) {
  const [editing, setEditing] = useState(!stored);
  const [visible, setVisible] = useState(false);
  const toast = useToast();
  useEffect(() => setEditing(!stored), [stored]);

  async function generate() {
    try {
      const { token } = await setup.token();
      onChange(token); setEditing(true); setVisible(true);
      toast("Token generated. Copy it into your Kubernetes audit webhook configuration before saving.");
    } catch (e) { toast(e.message, "error"); }
  }
  const canGenerate = field.id === "k8s_webhook_token";

  if (cleared) {
    return (
      <div className="row secret-row">
        <div className="input secret-stored faint">Will be removed when you apply</div>
        <button type="button" className="btn sm" onClick={onUndoClear}>Keep it</button>
      </div>
    );
  }
  if (!editing) {
    return (
      <div className="row secret-row">
        <div className="input secret-stored"><span className="dot-stored" aria-hidden="true" />Stored</div>
        <button type="button" className="btn sm" onClick={() => setEditing(true)}>Replace</button>
        <button type="button" className="btn sm ghost" onClick={onClear}>Remove</button>
      </div>
    );
  }
  return (
    <div className="row secret-row">
      <div style={{ position: "relative", flex: 1 }}>
        <input id={`f-${field.id}`} className="input mono" type={visible ? "text" : "password"} autoComplete="new-password"
               spellCheck={false} value={value || ""} placeholder={stored ? "Type a new value to replace the stored one" : field.placeholder}
               onChange={(e) => onChange(e.target.value)} style={{ paddingRight: 42 }} />
        <button type="button" className="btn icon ghost secret-eye" aria-label={visible ? "Hide" : "Show"}
                onClick={() => setVisible(!visible)}>{visible ? <EyeOff size={16} /> : <Eye size={16} />}</button>
      </div>
      {canGenerate && <button type="button" className="btn sm" onClick={generate}>Generate</button>}
      {canGenerate && value && visible && (
        <button type="button" className="btn sm ghost" onClick={() => navigator.clipboard?.writeText(value).then(() => toast("Copied"))}>
          <Copy size={14} />Copy</button>
      )}
      {stored && <button type="button" className="btn sm ghost" onClick={() => { onChange(""); setEditing(false); }}>Cancel</button>}
    </div>
  );
}

function KeyValueInput({ field, value, onChange }) {
  const rows = Object.entries(value || {});
  const roles = field.choices || [];
  const set = (next) => onChange(Object.fromEntries(next.filter(([k]) => k !== undefined)));
  return (
    <div className="stack" style={{ gap: 8 }}>
      {rows.map(([group, role], i) => (
        <div key={i} className="kv-row">
          <input className="input" aria-label="Directory group" value={group} placeholder="Directory group name or ID"
                 onChange={(e) => set(rows.map((r, j) => (j === i ? [e.target.value, r[1]] : r)))} />
          <select className="select" aria-label="REXDR role" value={role} onChange={(e) => set(rows.map((r, j) => (j === i ? [r[0], e.target.value] : r)))}>
            {roles.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
          </select>
          <button type="button" className="btn icon ghost" aria-label="Remove this group" onClick={() => set(rows.filter((_, j) => j !== i))}><Trash2 size={15} /></button>
        </div>
      ))}
      <div><button type="button" className="btn sm" onClick={() => set([...rows, ["", roles[0]?.value || "viewer"]])}><Plus size={14} />Add a group</button></div>
    </div>
  );
}

function Field({ field, form, setValue, stored, cleared, setCleared, error, source, extra }) {
  const value = form[field.id];
  const id = `f-${field.id}`;
  let control;
  switch (field.type) {
    case "bool":
      control = <Switch id={id} checked={value} onChange={(v) => setValue(field.id, v)} label={field.label} />;
      break;
    case "secret":
      control = <SecretInput field={field} stored={stored} value={value} onChange={(v) => setValue(field.id, v)}
                             cleared={cleared} onClear={() => setCleared(field.id, true)} onUndoClear={() => setCleared(field.id, false)} />;
      break;
    case "choice":
      control = extra?.interfaces ? extra.interfaces : (
        <select id={id} className="select" value={value ?? ""} onChange={(e) => setValue(field.id, e.target.value)}>
          {(field.choices || []).map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
        </select>
      );
      break;
    case "multichoice":
      control = (
        <div className="row" role="group" aria-label={field.label} style={{ flexWrap: "wrap", gap: 8 }}>
          {(field.choices || []).map((c) => {
            const on = (value || []).includes(c.value);
            return <button key={c.value} type="button" className="btn sm toggle" aria-pressed={on}
                           onClick={() => setValue(field.id, on ? value.filter((x) => x !== c.value) : [...(value || []), c.value])}>
              {on && <Check size={14} />}{c.label}</button>;
          })}
        </div>
      );
      break;
    case "keyvalue":
      control = <KeyValueInput field={field} value={value} onChange={(v) => setValue(field.id, v)} />;
      break;
    case "list":
      control = <input id={id} className="input" value={(value || []).join(", ")} placeholder={field.placeholder || "Separate with commas"}
                       onChange={(e) => setValue(field.id, e.target.value.split(",").map((x) => x.trim()).filter(Boolean))} />;
      break;
    case "number":
      control = <input id={id} className="input num" type="number" min={field.min} max={field.max} value={value ?? ""}
                       onChange={(e) => setValue(field.id, e.target.value === "" ? "" : Number(e.target.value))} />;
      break;
    default:
      control = (
        <>
          <input id={id} className={`input${field.type === "url" ? " mono" : ""}`} type="text" value={value ?? ""} placeholder={field.placeholder}
                 spellCheck={false} list={extra?.datalist ? `${id}-list` : undefined} onChange={(e) => setValue(field.id, e.target.value)} />
          {extra?.datalist && <datalist id={`${id}-list`}>{extra.datalist.map((m) => <option key={m} value={m} />)}</datalist>}
        </>
      );
  }
  const wide = ["bool", "keyvalue", "multichoice"].includes(field.type) || extra?.interfaces;
  return (
    <div className={`field${wide ? " wide" : ""}`}>
      {field.type !== "bool" && (
        <label htmlFor={id} title={field.env ? `Sets ${field.env}` : undefined}>
          {field.label}{field.required && <span className="req" aria-hidden="true"> required</span>}
          {source === "env" && <span className="from-env">from .env</span>}
        </label>
      )}
      {control}
      {field.help && <div className="field-help">{field.help}</div>}
      {error && <div className="field-error" role="alert">{error}</div>}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Tables: zones and Windows servers
// ---------------------------------------------------------------------------

function ZonesEditor({ zones, setZones, kinds, errors }) {
  const update = (i, patch) => setZones(zones.map((z, j) => (j === i ? { ...z, ...patch } : z)));
  return (
    <div className="stack" style={{ gap: 10 }}>
      <div className="edit-table zones" role="table" aria-label="Network zones">
        <div className="edit-head" role="row"><span>Name</span><span>Identifier</span><span>Address range</span><span>What lives there</span><span /></div>
        {zones.map((z, i) => (
          <div key={i} className={`edit-row${errors[`zone-${i}`] ? " has-error" : ""}`} role="row">
            <input className="input" aria-label={`Zone ${i + 1} name`} value={z.display_name || ""} placeholder="Head-office staff"
                   onChange={(e) => update(i, { display_name: e.target.value, ...(z._auto !== false ? { zone_id: slug(e.target.value) } : {}) })} />
            <input className="input mono" aria-label={`Zone ${i + 1} identifier`} value={z.zone_id || ""} placeholder="staff"
                   onChange={(e) => update(i, { zone_id: e.target.value, _auto: false })} />
            <input className="input mono" aria-label={`Zone ${i + 1} address range`} value={z.cidr || ""} placeholder="10.20.0.0/16"
                   onChange={(e) => update(i, { cidr: e.target.value })} />
            <select className="select" aria-label={`Zone ${i + 1} kind`} value={z.kind || "other"} onChange={(e) => update(i, { kind: e.target.value })}>
              {kinds.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}
            </select>
            <button type="button" className="btn icon ghost" aria-label={`Remove zone ${i + 1}`} onClick={() => setZones(zones.filter((_, j) => j !== i))}><Trash2 size={15} /></button>
          </div>
        ))}
      </div>
      {Object.entries(errors).filter(([k]) => k.startsWith("zone-")).map(([k, v]) => <div key={k} className="field-error" role="alert">{v}</div>)}
      <div><button type="button" className="btn sm" onClick={() => setZones([...zones, { display_name: "", zone_id: "", cidr: "", kind: "staff" }])}><Plus size={14} />Add a zone</button></div>
      <p className="field-help">Servers, DMZ and operational technology count as critical; guest, DMZ and other count as untrusted. Detections weigh traffic between them accordingly.</p>
    </div>
  );
}

function TargetsEditor({ targets, setTargets, roles, errors }) {
  const update = (i, patch) => setTargets(targets.map((t, j) => (j === i ? { ...t, ...patch } : t)));
  return (
    <div className="stack" style={{ gap: 10 }}>
      <div className="edit-table targets" role="table" aria-label="Windows servers">
        <div className="edit-head" role="row"><span>Server name</span><span>IP address</span><span>Role</span><span /></div>
        {targets.map((t, i) => (
          <div key={i} className={`edit-row${errors[`target-${i}`] ? " has-error" : ""}`} role="row">
            <input className="input mono" aria-label={`Server ${i + 1} name`} value={t.name || ""} placeholder="DC01" onChange={(e) => update(i, { name: e.target.value })} />
            <input className="input mono" aria-label={`Server ${i + 1} address`} value={t.ip || ""} placeholder="10.10.1.10" onChange={(e) => update(i, { ip: e.target.value })} />
            <select className="select" aria-label={`Server ${i + 1} role`} value={t.role || "server"} onChange={(e) => update(i, { role: e.target.value })}>
              {roles.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
            </select>
            <button type="button" className="btn icon ghost" aria-label={`Remove server ${i + 1}`} onClick={() => setTargets(targets.filter((_, j) => j !== i))}><Trash2 size={15} /></button>
          </div>
        ))}
      </div>
      {Object.entries(errors).filter(([k]) => k.startsWith("target-")).map(([k, v]) => <div key={k} className="field-error" role="alert">{v}</div>)}
      <div><button type="button" className="btn sm" onClick={() => setTargets([...targets, { name: "", ip: "", role: targets.length ? "server" : "domain_controller" }])}><Plus size={14} />Add a server</button></div>
      <p className="field-help">List every domain controller, then the servers whose Security logs matter (file, database, mail). Workstations are optional.</p>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Capture card picker: live packet rates, so the mirror port shows itself
// ---------------------------------------------------------------------------

function useInterfaceRates() {
  const [rows, setRows] = useState(null);
  const [error, setError] = useState(null);
  const last = useRef(null);
  useEffect(() => {
    let alive = true;
    async function sample() {
      try {
        const now = await setup.interfaces();
        const t = performance.now();
        if (!alive) return;
        const before = last.current;
        setRows(now.interfaces.map((c) => {
          const prev = before?.data.find((p) => p.name === c.name);
          const secs = before ? (t - before.t) / 1000 : 0;
          return { ...c, rate: prev && secs > 0 ? Math.max(0, Math.round((c.rx_packets - prev.rx_packets) / secs)) : null };
        }));
        last.current = { data: now.interfaces, t };
        setError(null);
      } catch (e) { if (alive) setError(e); }
    }
    sample();
    const timer = setInterval(sample, 2500);
    return () => { alive = false; clearInterval(timer); };
  }, []);
  return { rows, error };
}

function InterfacePicker({ value, onChange }) {
  const { rows, error } = useInterfaceRates();
  if (error) return <div className="field-error">Could not list this server's network cards ({error.message}). The network flow engine may still be starting.</div>;
  if (!rows) return <div className="faint">Reading this server's network cards…</div>;
  return (
    <div className="nic-list" role="radiogroup" aria-label="Capture network card">
      {rows.map((c) => (
        <button key={c.name} type="button" role="radio" aria-checked={value === c.name} className="nic" onClick={() => onChange(c.name)}>
          <span className="nic-radio" aria-hidden="true" />
          <span className="nic-name mono">{c.name}</span>
          <span className="faint mono nic-mac">{c.mac}</span>
          <span className="nic-rate num">{c.rate === null ? "measuring…" : `${c.rate.toLocaleString()} packets/s`}</span>
          <span className={`nic-link ${c.state === "up" ? "up" : ""}`}>{c.state === "up" ? "Link up" : "No link"}</span>
        </button>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Test results
// ---------------------------------------------------------------------------

function TestResult({ outcome, running, stored }) {
  if (running) return <div className="test-result glass"><RefreshCw size={15} className="spin" /> Testing against the live system…</div>;
  const r = outcome || stored;
  if (!r) return null;
  return (
    <div className="test-result glass" aria-live="polite">
      <div className="row" style={{ gap: 10 }}>
        <StatePill state={r.ok ? "passing" : "failing"} label={r.ok ? "Passed" : "Failed"} />
        <span style={{ fontWeight: 500 }}>{r.summary}</span>
        <span className="spacer" />
        {!outcome && stored?.at && <span className="faint" style={{ fontSize: 12.5 }}>{since(stored.at)} by {stored.by}</span>}
      </div>
      {outcome?.checks?.length > 0 && (
        <ul className="checks">
          {outcome.checks.map((c, i) => (
            <li key={i} className={c.ok ? "ok" : "bad"}>
              {c.ok ? <Check size={15} /> : <X size={15} />}
              <span className="check-name">{c.name}</span>
              <span className="muted">{c.detail}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// A step
// ---------------------------------------------------------------------------

function initialForm(section, state) {
  const form = {};
  for (const f of section.fields) {
    const v = state.values[f.id];
    form[f.id] = f.type === "secret" ? "" : v ?? f.default ?? (f.type === "keyvalue" ? {} : f.type === "list" || f.type === "multichoice" ? [] : "");
  }
  return form;
}

function Step({ section, state, onSaved, onNext }) {
  const toast = useToast();
  const [form, setForm] = useState(() => initialForm(section, state));
  const [zones, setZones] = useState(state.zones);
  const [targets, setTargets] = useState(state.targets);
  const [cleared, setClearedMap] = useState({});
  const [errors, setErrors] = useState({});
  const [outcome, setOutcome] = useState(null);
  const [testing, setTesting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [models, setModels] = useState([]);

  const setValue = (id, v) => {
    // a new AI provider starts clean: the old address or model would point it at the wrong service
    const reset = id === "ai_provider" ? { ai_base_url: "", ai_model: "" } : {};
    setForm((f) => ({ ...f, ...reset, [id]: v }));
    setErrors((e) => ({ ...e, [id]: undefined }));
    if (id === "ai_provider") setModels([]);
  };
  const setCleared = (id, on) => setClearedMap((c) => ({ ...c, [id]: on }));
  // what the stored state would be after this step's edits, for show_if
  const effective = { ...Object.fromEntries(Object.entries(state.values).map(([k, v]) => [k, v?.set !== undefined ? v.set : v])), ...form };

  function body() {
    const values = {};
    for (const f of section.fields) {
      if (!shown(f, effective) && f.type !== "secret") continue;
      if (f.type === "secret") { if (form[f.id]) values[f.id] = form[f.id]; continue; }
      values[f.id] = form[f.id];
    }
    return { values, clear: Object.keys(cleared).filter((k) => cleared[k]),
             ...(section.kind === "zones" ? { zones: zones.map(({ _auto, ...z }) => z) } : {}),
             ...(section.kind === "targets" ? { targets } : {}) };
  }

  async function save(andNext) {
    setSaving(true);
    try {
      const next = await setup.save(section.id, body());
      setErrors({}); setClearedMap({});
      onSaved(next);
      toast(`${section.title} saved. Apply when every step is ready.`);
      if (andNext) onNext();
    } catch (e) {
      setErrors(e.fields || {});
      toast(e.message, "error");
    } finally { setSaving(false); }
  }
  async function test() {
    setTesting(true); setOutcome(null);
    try {
      const r = await setup.test(section.id, body());
      setOutcome(r);
      if (r.models?.length) setModels(r.models);
      onSaved(null);
    } catch (e) { setOutcome({ ok: false, summary: e.message, checks: [] }); }
    finally { setTesting(false); }
  }
  async function skip() {
    try { onSaved(await setup.save(section.id, { skipped: true })); onNext(); } catch (e) { toast(e.message, "error"); }
  }

  const fields = section.fields.filter((f) => shown(f, effective));
  return (
    <Panel title={section.title} note={section.summary}
           actions={<StepStatus status={state.status[section.id]} section={section} />}>
      <div className="step-body">
        {section.kind === "zones" && <ZonesEditor zones={zones} setZones={setZones} kinds={state.zone_kinds} errors={errors} />}
        {fields.length > 0 && (
          <div className="form-grid">
            {fields.map((f) => (
              <Field key={f.id} field={f} form={form} setValue={setValue} error={errors[f.id]} source={state.sources?.[f.id]}
                     stored={state.values[f.id]?.set} cleared={cleared[f.id]} setCleared={setCleared}
                     extra={f.id === "capture_interface" ? { interfaces: <InterfacePicker value={form[f.id]} onChange={(v) => setValue(f.id, v)} /> }
                       : f.id === "ai_model" && models.length ? { datalist: models } : undefined} />
            ))}
          </div>
        )}
        {section.kind === "targets" && (
          <>
            <h3 className="sub-head">Servers to read</h3>
            <TargetsEditor targets={targets} setTargets={setTargets} roles={state.target_roles} errors={errors} />
          </>
        )}
        {section.id === "ai" && models.length > 0 && (
          <p className="field-help">Your key can use {models.length} models. Start typing in Model to pick one.</p>
        )}
        <TestResult outcome={outcome} running={testing} stored={state.tests?.[section.id]} />
      </div>
      <div className="step-actions">
        {section.optional && <button type="button" className="btn ghost" onClick={skip}>Skip this step</button>}
        <span className="spacer" />
        {section.testable && <button type="button" className="btn" onClick={test} disabled={testing}>{testing ? "Testing…" : "Test connection"}</button>}
        <button type="button" className="btn" onClick={() => save(false)} disabled={saving}>Save</button>
        <button type="button" className="btn primary" onClick={() => save(true)} disabled={saving}>Save and continue</button>
      </div>
    </Panel>
  );
}

function AlertsStep({ onNext }) {
  return (
    <div className="stack" style={{ gap: 18 }}>
      <Panel title={ALERTS.title} note={ALERTS.summary}>
        <p className="muted" style={{ margin: 0 }}>Channels take effect as soon as you add them; they do not wait for Apply. Use Test on each one.</p>
      </Panel>
      <Channels />
      <div className="row"><span className="spacer" /><button type="button" className="btn primary" onClick={onNext}>Continue</button></div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Review and Apply
// ---------------------------------------------------------------------------

function Review({ state, sections, channelCount, go, onApplied }) {
  const toast = useToast();
  const [confirm, setConfirm] = useState(false);
  const [applying, setApplying] = useState(false);
  const blocking = sections.filter((s) => !s.optional && s.kind !== "review" && state.status[s.id] === "missing");
  const failed = sections.filter((s) => state.status[s.id] === "failed");
  const untested = sections.filter((s) => s.testable && state.status[s.id] === "complete");

  async function apply() {
    setApplying(true);
    try { const r = await setup.apply(); setConfirm(false); onApplied(r); }
    catch (e) { toast(e.message, "error"); }
    finally { setApplying(false); }
  }

  return (
    <div className="stack" style={{ gap: 18 }}>
      <Panel title="Review" note={state.applied_at ? `Last applied ${since(state.applied_at)} by ${state.applied_by}.` : "Nothing has been applied yet."}>
        <div className="review-list">
          {sections.filter((s) => s.kind !== "review").map((s) => {
            const st = s.id === "alerts" ? (channelCount ? "complete" : "optional") : state.status[s.id];
            const t = state.tests?.[s.id];
            return (
              <button key={s.id} type="button" className="review-row" onClick={() => go(s.id)}>
                <span className="review-title">{s.title}</span>
                <span className="muted review-detail">
                  {s.id === "alerts" ? (channelCount ? `${channelCount} channel${channelCount > 1 ? "s" : ""}` : "None yet")
                    : st === "tested" ? t?.summary : st === "failed" ? t?.summary : st === "optional" ? "Not used" : st === "skipped" ? "Skipped"
                    : st === "missing" ? "Needs filling in" : s.testable ? "Saved; run its test before applying" : "Saved"}
                </span>
                <StepStatus status={st} section={s} live={s.id === "alerts" && channelCount > 0} />
              </button>
            );
          })}
        </div>
      </Panel>

      <Panel title="Apply">
        <div className="apply-box">
          <p style={{ margin: 0 }}>
            Apply writes these settings, records the change in the evidence vault (ISO 27001 A.8.9, configuration
            management) and restarts only the services that read what changed. Those services pause for about thirty seconds.
          </p>
          {blocking.length > 0 && <div className="field-error">Finish these first: {blocking.map((s) => s.title).join(", ")}.</div>}
          {!blocking.length && failed.length > 0 && (
            <div className="warn-note"><TriangleAlert size={15} />Tests failed: {failed.map((s) => s.title).join(", ")}. You can apply anyway (a firewall rule may still be on its way); those parts start working once the test passes.</div>
          )}
          {!blocking.length && untested.length > 0 && (
            <div className="warn-note"><TriangleAlert size={15} />Not tested yet: {untested.map((s) => s.title).join(", ")}. You can apply anyway.</div>
          )}
          <div className="row" style={{ gap: 10 }}>
            <button type="button" className="btn primary" disabled={!state.ready_to_apply || !state.pending} onClick={() => setConfirm(true)}>Apply settings</button>
            {state.pending && <DiscardButton onDone={onApplied} />}
            {!state.pending && <span className="faint">No unapplied changes.</span>}
          </div>
        </div>
      </Panel>

      <Modal open={confirm} onClose={() => setConfirm(false)} title="Apply these settings?"
             footer={<><button className="btn" onClick={() => setConfirm(false)}>Cancel</button>
               <button className="btn primary" data-autofocus onClick={apply} disabled={applying}>{applying ? "Applying…" : "Apply settings"}</button></>}>
        <p className="muted" style={{ margin: 0 }}>The services that read the changed settings restart one after another and pick them up. Detection on those services pauses briefly. The change is recorded under your name.</p>
      </Modal>
    </div>
  );
}

function DiscardButton({ onDone }) {
  const [open, setOpen] = useState(false);
  const toast = useToast();
  async function discard() {
    try { await setup.discard(); setOpen(false); toast("Unapplied changes discarded"); onDone(null); } catch (e) { toast(e.message, "error"); }
  }
  return (
    <>
      <button type="button" className="btn ghost" onClick={() => setOpen(true)}>Discard changes</button>
      <Modal open={open} onClose={() => setOpen(false)} title="Discard unapplied changes?"
             footer={<><button className="btn" onClick={() => setOpen(false)}>Keep them</button><button className="btn danger" onClick={discard}>Discard</button></>}>
        <p className="muted" style={{ margin: 0 }}>Every step goes back to the settings in use now. Test results since the last Apply are dropped too.</p>
      </Modal>
    </>
  );
}

function Restarting({ result, onClose }) {
  const [health, setHealth] = useState({});
  const started = useRef(Date.now());
  useEffect(() => {
    if (!result.restarting.length) return undefined;
    let alive = true;
    async function poll() {
      try {
        const r = await setup.services();
        if (alive) setHealth(Object.fromEntries(r.services.map((s) => [s.service, s.healthy])));
      } catch { /* the setup service itself is fine; a gateway blip is retried */ }
    }
    const first = setTimeout(poll, 4000);
    const timer = setInterval(poll, 2500);
    return () => { alive = false; clearTimeout(first); clearInterval(timer); };
  }, [result]);
  const waited = Date.now() - started.current > 6000;
  const done = result.restarting.every((s) => waited && health[s]);
  return (
    <Panel title={done || !result.restarting.length ? "Settings applied" : "Applying settings"}
           note={`Version ${result.version}. ${result.changed.length} setting${result.changed.length === 1 ? "" : "s"} changed. Recorded in the evidence vault.`}>
      {result.restarting.length ? (
        <div className="svc-grid">
          {result.restarting.map((s) => (
            <div key={s} className="glass svc">
              <span>{serviceName(s)}</span>
              <StatePill state={waited && health[s] ? "passing" : "excepted"} label={waited && health[s] ? "Running" : "Restarting"} />
            </div>
          ))}
        </div>
      ) : <p className="muted">No service reads what changed, so nothing restarts.</p>}
      <div className="row" style={{ marginTop: 18 }}>
        <span className="spacer" />
        <button type="button" className="btn primary" onClick={onClose} disabled={!done && result.restarting.length > 0 && !waited}>Done</button>
      </div>
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Page
// ---------------------------------------------------------------------------

export default function Setup() {
  const { can } = useSession();
  const { step } = useParams();
  const navigate = useNavigate();
  const result = useAsync(() => setup.state(), []);
  const channels = useAsync(() => (can() ? integrations.channels() : Promise.resolve({ channels: [] })), []);
  const [state, setState] = useState(null);
  const [applied, setApplied] = useState(null);
  const [version, setVersion] = useState(0);        // remount a step after Discard
  useEffect(() => { if (result.data) setState(result.data); }, [result.data]);

  const sections = useMemo(() => {
    if (!state) return [];
    const list = [...state.sections];
    list.splice(list.findIndex((s) => s.id === "sso") + 1, 0, ALERTS);
    return list;
  }, [state]);
  const current = sections.find((s) => s.id === step) || sections.find((s) => !s.optional && state?.status[s.id] === "missing") || sections[0];
  const go = (id) => navigate(`/setup/${id}`);
  const next = () => { const i = sections.indexOf(current); if (sections[i + 1]) go(sections[i + 1].id); };
  const refresh = async (fresh) => { if (fresh) setState(fresh); else setState(await setup.state()); };
  const channelCount = channels.data?.channels?.length || 0;

  if (!can()) return <div className="page-inner"><PageHeader title="Setup" lede="Only administrators can change how REXDR is connected." /></div>;
  if (result.error) {
    return (
      <div className="page-inner">
        <PageHeader title="Setup" />
        {result.error.status === 403
          ? <Panel title="Setup is for the provider's administrators">
              <p className="muted" style={{ margin: 0 }}>This installation is run by a provider. Ask them to change connections or credentials; organisation administrators manage people and alert channels under Administration.</p>
            </Panel>
          : [404, 502, 503].includes(result.error.status)
            ? <Panel title="Setup is not part of this installation">
                <p className="muted" style={{ margin: 0 }}>Installations on Kubernetes are configured with Helm values, so changes go through review like any other cluster change. See the deployment guide, under Kubernetes. If this is a Docker installation, the setup service is not running: start it with <span className="mono">docker compose up -d setup</span>.</p>
              </Panel>
            : <ErrorNote error={result.error} retry={result.reload} />}
      </div>
    );
  }

  const required = sections.filter((s) => !s.optional && s.kind !== "review");
  const doneCount = required.filter((s) => ["tested", "complete"].includes(state?.status[s.id])).length;

  return (
    <div className="page-inner">
      <PageHeader title="Setup"
        lede="Connect REXDR to this organisation: its network, directory, cloud, feeds, AI and the tools people already use. Each step saves to a draft you can test; nothing changes until you apply."
        actions={state && (state.pending
          ? <><span className="chip tinted" style={{ color: "var(--state-excepted)" }}><span className="dot" />Unapplied changes</span>
              <button className="btn primary" onClick={() => go("review")}>Review and apply</button></>
          : state.applied_at && <span className="faint">Applied {since(state.applied_at)}</span>)} />
      <Async result={{ ...result, loading: !state, data: state }} rows={8}>
        {() => applied ? (
          <Restarting result={applied} onClose={() => { setApplied(null); refresh(); go("review"); }} />
        ) : (
          <div className="setup-layout">
            <nav className="glass setup-steps" aria-label="Setup steps">
              <div className="setup-progress">
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <span style={{ fontWeight: 600 }}>{doneCount} of {required.length} required steps</span>
                </div>
                <div className="progress-track" aria-hidden="true"><div style={{ width: `${(100 * doneCount) / Math.max(required.length, 1)}%` }} /></div>
              </div>
              {GROUPS.map((g) => (
                <div key={g.title} className="step-group">
                  <div className="faint step-group-title">{g.title}</div>
                  {g.ids.map((id) => sections.find((s) => s.id === id)).filter(Boolean).map((s) => {
                    const st = s.id === "alerts" ? (channelCount ? "complete" : "optional") : s.id === "review" ? null : state.status[s.id];
                    const Icon = STATUS[st]?.Icon;
                    return (
                      <Link key={s.id} to={`/setup/${s.id}`} className={`step-link${current.id === s.id ? " active" : ""}`} aria-current={current.id === s.id ? "step" : undefined}>
                        <span className={`step-mark ${st || "review"}`} aria-hidden="true">{Icon ? <Icon size={12} strokeWidth={2.4} /> : null}</span>
                        <span className="step-title">{s.title}</span>
                        <span className="sr-only">{STATUS[st]?.label}</span>
                      </Link>
                    );
                  })}
                </div>
              ))}
            </nav>
            <div className="setup-main">
              {current.kind === "review"
                ? <Review state={state} sections={sections} channelCount={channelCount} go={go}
                          onApplied={(r) => { if (r?.applied) setApplied(r); else setVersion((v) => v + 1); refresh(); }} />
                : current.kind === "channels"
                  ? <AlertsStep onNext={() => { channels.reload(); next(); }} />
                  : <Step key={`${current.id}-${version}`} section={current} state={state} onSaved={refresh} onNext={next} />}
            </div>
          </div>
        )}
      </Async>
    </div>
  );
}
