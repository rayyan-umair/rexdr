/**
 * rexdr - Frontend
 * v2/pages/Admin.jsx - Administration
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : People and roles (including time-limited auditor accounts),
 *           where alerts are delivered, the platform's own audit log, and
 *           the health and version of every service.
 *
 * Updated : 2026-12-13 - Channels is exported for the setup wizard.
 *
 * --- Part of the REXDR platform. ---
 */

import { useState } from "react";
import { Plus } from "lucide-react";
import { gateway, integrations } from "../../lib/api";
import { useSession } from "../session";
import { Async, Modal, PageHeader, Panel, Segmented, StatePill, Table, Tag, since, stamp, useAsync, useToast } from "../ui";

const ROLES = { admin: "Administrator", responder: "Incident Responder", analyst: "Security Analyst", grc: "GRC Lead", viewer: "Viewer" };
const CHANNEL_FIELDS = {
  webhook: [["url", "Endpoint URL"], ["secret", "Signing secret"]], slack: [["url", "Incoming webhook URL"]],
  teams: [["url", "Workflow webhook URL"]], email: [["smtp_host", "SMTP host"], ["from_address", "From"], ["to_addresses", "To (comma separated)"]],
  jira: [["base_url", "Jira URL"], ["email", "Account email"], ["api_token", "API token"], ["project_key", "Project key"]],
  servicenow: [["instance_url", "Instance URL"], ["username", "Username"], ["password", "Password"]],
};

function People() {
  const users = useAsync(() => gateway.users(), []);
  const toast = useToast();
  const [mode, setMode] = useState(null);
  const [form, setForm] = useState({ username: "", display_name: "", email: "", role: "analyst", audit_scope: "", days: 30 });
  const [secret, setSecret] = useState(null);

  async function create() {
    try {
      const r = mode === "auditor" ? await gateway.inviteAuditor({ ...form, days: Number(form.days) }) : await gateway.createUser(form);
      setSecret(r.temporary_password); setMode(null); users.reload();
    } catch (e) { toast(e.message, "error"); }
  }
  async function toggle(u) {
    try { await gateway.updateUser(u.user_id, { is_active: !u.is_active }); users.reload(); } catch (e) { toast(e.message, "error"); }
  }

  return (
    <Panel title="People and roles" actions={<><button className="btn sm" onClick={() => setMode("auditor")}>Invite an auditor</button>
      <button className="btn sm primary" onClick={() => setMode("user")}><Plus size={14} />Add a person</button></>}>
      <Async result={users} rows={5}>
        {(d) => (
          <Table rows={d.users} rowKey={(u) => u.user_id} columns={[
            { key: "n", label: "Person", render: (u) => <div><div style={{ fontWeight: 500 }}>{u.display_name || u.username}</div><div className="faint" style={{ fontSize: 12.5 }}>{u.username}</div></div> },
            { key: "r", label: "Role", width: 170, render: (u) => <Tag>{u.role_label}</Tag> },
            { key: "m", label: "Sign-in", width: 150, render: (u) => u.sso_subject ? <span className="muted">Single sign-on</span> : u.totp_enabled ? <span className="muted">Password + MFA</span> : <span style={{ color: "var(--state-atrisk)" }}>Password only</span> },
            { key: "l", label: "Last sign-in", width: 140, render: (u) => <span className="faint">{since(u.last_login)}</span> },
            { key: "s", label: "Access", width: 190, render: (u) => !u.is_active ? <StatePill state="not_assessed" label="Disabled" />
              : u.expires_at ? <StatePill state="excepted" label={`Expires ${since(u.expires_at)}`} /> : <StatePill state="passing" label="Active" /> },
            { key: "a", label: "", width: 100, align: "right", render: (u) => <button className="btn sm ghost" onClick={() => toggle(u)}>{u.is_active ? "Disable" : "Enable"}</button> },
          ]} />
        )}
      </Async>

      <Modal open={!!mode} onClose={() => setMode(null)} title={mode === "auditor" ? "Invite an external auditor" : "Add a person"}
             footer={<><button className="btn" onClick={() => setMode(null)}>Cancel</button><button className="btn primary" disabled={!form.username} onClick={create}>Create account</button></>}>
        <div className="stack" style={{ gap: 12 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
            <div className="field"><label htmlFor="un">Username</label><input id="un" className="input" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} /></div>
            <div className="field"><label htmlFor="dn">Name</label><input id="dn" className="input" value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} /></div>
          </div>
          <div className="field"><label htmlFor="em">Email</label><input id="em" type="email" className="input" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} /></div>
          {mode === "auditor" ? (
            <div style={{ display: "grid", gridTemplateColumns: "1.5fr 1fr", gap: 10 }}>
              <div className="field"><label htmlFor="sc">Audit id</label><input id="sc" className="input mono" value={form.audit_scope} onChange={(e) => setForm({ ...form, audit_scope: e.target.value })} /></div>
              <div className="field"><label htmlFor="dy">Access for (days)</label><input id="dy" type="number" min={1} max={180} className="input" value={form.days} onChange={(e) => setForm({ ...form, days: e.target.value })} /></div>
            </div>
          ) : (
            <div className="field"><label htmlFor="rl">Role</label>
              <select id="rl" className="select" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
                {Object.entries(ROLES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></div>
          )}
          <p className="faint" style={{ fontSize: 12.5 }}>A temporary password is shown once. The person must change it at first sign-in.</p>
        </div>
      </Modal>
      <Modal open={!!secret} onClose={() => setSecret(null)} title="Temporary password" footer={<button className="btn primary" onClick={() => setSecret(null)}>Done</button>}>
        <p className="muted">Share it through a separate channel. It will not be shown again.</p>
        <div className="glass mono" style={{ padding: 14, borderRadius: 10, fontSize: 16, marginTop: 12, userSelect: "all" }}>{secret}</div>
      </Modal>
    </Panel>
  );
}

/** Alert channels; also the setup wizard's "Alerts and tickets" step. */
export function Channels() {
  const channels = useAsync(() => integrations.channels(), []);
  const deliveries = useAsync(() => integrations.deliveries(), []);
  const toast = useToast();
  const [adding, setAdding] = useState(false);
  const [form, setForm] = useState({ name: "", type: "teams", config: {}, min_severity: "high" });

  async function create() {
    const config = { ...form.config };
    if (config.to_addresses) config.to_addresses = config.to_addresses.split(",").map((s) => s.trim());
    try { await integrations.create({ ...form, config }); setAdding(false); toast("Channel added"); channels.reload(); }
    catch (e) { toast(e.message, "error"); }
  }
  async function test(id) {
    try { const r = await integrations.test(id); toast(r.ok ? "Test message delivered" : r.detail, r.ok ? "ok" : "error"); } catch (e) { toast(e.message, "error"); }
  }

  return (
    <div className="grid cols-12">
      <Panel className="span-8" title="Where alerts go" actions={<button className="btn sm primary" onClick={() => setAdding(true)}><Plus size={14} />Add a channel</button>}>
        <Async result={channels} rows={4}>
          {(d) => (
            <Table rows={d.channels} rowKey={(c) => c.channel_id} columns={[
              { key: "n", label: "Channel", render: (c) => <div><div style={{ fontWeight: 500 }}>{c.name}</div><div className="faint" style={{ fontSize: 12.5 }}>{c.events.join(", ")}</div></div> },
              { key: "t", label: "Type", width: 110, render: (c) => <Tag>{c.type}</Tag> },
              { key: "m", label: "From severity", width: 120, render: (c) => <span className="muted">{c.min_severity}</span> },
              { key: "s", label: "", width: 160, align: "right", render: (c) => <div className="row" style={{ justifyContent: "flex-end" }}>
                <StatePill state={c.enabled ? "passing" : "not_assessed"} label={c.enabled ? "On" : "Off"} />
                <button className="btn sm" onClick={() => test(c.channel_id)}>Test</button></div> },
            ]} />
          )}
        </Async>
      </Panel>
      <Panel className="span-4" title="Recent deliveries">
        <Async result={deliveries} rows={4}>
          {(d) => <div className="stack" style={{ gap: 8 }}>{d.deliveries.slice(0, 8).map((x) => (
            <div key={x.delivery_id} className="row" style={{ justifyContent: "space-between", fontSize: 13 }}>
              <span>{x.event}</span><span className="row" style={{ gap: 8 }}><span className="faint">{since(x.ts)}</span>
              <StatePill state={x.status === "delivered" ? "passing" : "failing"} label={x.status} /></span>
            </div>))}</div>}
        </Async>
      </Panel>
      <Modal open={adding} onClose={() => setAdding(false)} title="Add a channel"
             footer={<><button className="btn" onClick={() => setAdding(false)}>Cancel</button><button className="btn primary" disabled={!form.name} onClick={create}>Add channel</button></>}>
        <div className="stack" style={{ gap: 12 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1.4fr 1fr", gap: 10 }}>
            <div className="field"><label htmlFor="cn">Name</label><input id="cn" className="input" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
            <div className="field"><label htmlFor="ct">Type</label>
              <select id="ct" className="select" value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value, config: {} })}>
                {Object.keys(CHANNEL_FIELDS).map((t) => <option key={t} value={t}>{t}</option>)}</select></div>
          </div>
          {CHANNEL_FIELDS[form.type].map(([key, label]) => (
            <div key={key} className="field"><label htmlFor={`cf-${key}`}>{label}</label>
              <input id={`cf-${key}`} className="input" type={/secret|token|password/.test(key) ? "password" : "text"} value={form.config[key] || ""}
                     onChange={(e) => setForm({ ...form, config: { ...form.config, [key]: e.target.value } })} /></div>
          ))}
          <p className="faint" style={{ fontSize: 12.5 }}>Secrets are encrypted at rest and never shown again.</p>
        </div>
      </Modal>
    </div>
  );
}

function AuditLog() {
  const log = useAsync(() => gateway.auditLog(200), []);
  return (
    <Panel title="Platform audit log" note="Every sign-in and every change on REXDR. Entries are sealed into the evidence vault within a minute.">
      <Async result={log} rows={8}>
        {(d) => (
          <Table rows={d.entries} rowKey={(e) => e.entry_id} columns={[
            { key: "t", label: "When", width: 170, render: (e) => <span className="faint">{stamp(e.ts)}</span> },
            { key: "a", label: "Who", width: 150, render: (e) => <div>{e.actor}<div className="faint" style={{ fontSize: 12 }}>{e.role}</div></div> },
            { key: "w", label: "What", render: (e) => <span>{e.action === "api.request" ? <span className="mono">{e.method} {e.path}</span> : e.action}</span> },
            { key: "o", label: "Outcome", width: 110, render: (e) => <StatePill state={e.outcome === "denied" || e.outcome === "locked" ? "failing" : "passing"} label={e.outcome} /> },
            { key: "s", label: "Sealed", width: 90, render: (e) => <span className="faint">{e.sealed ? "Yes" : "Pending"}</span> },
          ]} />
        )}
      </Async>
    </Panel>
  );
}

function Fleet() {
  const fleet = useAsync(() => gateway.fleet(), []);
  return (
    <Panel title="Services" note="Health and version of every REXDR service, checked every minute.">
      <Async result={fleet} rows={6}>
        {(f) => (
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(220px, 1fr))", gap: 10 }}>
            {f.services.map((s) => (
              <div key={s.service} className="glass row" style={{ padding: "12px 14px", borderRadius: 12, justifyContent: "space-between" }}>
                <div><div style={{ fontWeight: 500 }}>{s.service.replaceAll("_", " ")}</div><div className="faint mono">{s.version || "—"}</div></div>
                <StatePill state={s.status === "healthy" ? "passing" : s.status === "degraded" ? "at_risk" : "failing"} label={s.status} />
              </div>
            ))}
          </div>
        )}
      </Async>
    </Panel>
  );
}

export default function Admin() {
  const { can } = useSession();
  const [tab, setTab] = useState("people");
  if (!can()) return <div className="page-inner"><PageHeader title="Administration" lede="Only administrators can manage people, channels and the platform." /></div>;
  return (
    <div className="page-inner">
      <PageHeader title="Administration" lede="Who can use REXDR, where it sends alerts, what happened on the platform, and how its services are running."
        actions={<Segmented label="Section" value={tab} onChange={setTab} options={[{ value: "people", label: "People" }, { value: "channels", label: "Alert channels" },
          { value: "audit", label: "Audit log" }, { value: "fleet", label: "Services" }]} />} />
      {tab === "people" && <People />}
      {tab === "channels" && <Channels />}
      {tab === "audit" && <AuditLog />}
      {tab === "fleet" && <Fleet />}
    </div>
  );
}
