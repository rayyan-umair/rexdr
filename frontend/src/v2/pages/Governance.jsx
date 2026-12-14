/**
 * rexdr - Frontend
 * v2/pages/Governance.jsx - Exceptions and policies
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : Accepted risk, written down properly: every exception names its
 *           scope, reason, compensating control, owner and expiry, and
 *           expires on its own. Policies are linked to the controls they
 *           govern, with review dates that surface before they lapse.
 *
 * --- Part of the REXDR platform. ---
 */

import { useState } from "react";
import { Plus } from "lucide-react";
import { assurance } from "../../lib/api";
import { useSession } from "../session";
import { Async, Modal, PageHeader, Panel, Segmented, StatePill, Table, Tag, since, stamp, useAsync, useToast } from "../ui";

const SCOPES = { control: "Control", test: "Control test", asset: "Asset", finding: "Finding", detection: "Detection", zone: "Network zone" };
const EX_STATE = { active: ["excepted", "Active"], expired: ["at_risk", "Expired"], revoked: ["not_assessed", "Revoked"] };

function inDays(d) { return new Date(Date.now() + d * 86400000).toISOString().slice(0, 10); }

export default function Governance() {
  const [tab, setTab] = useState("exceptions");
  const exceptions = useAsync(() => assurance.exceptions(), []);
  const policies = useAsync(() => assurance.policies(), []);
  const { can } = useSession();
  const toast = useToast();
  const [creating, setCreating] = useState(false);
  const [form, setForm] = useState({ scope_type: "control", scope_id: "", title: "", reason: "", compensating_control: "", risk_owner: "", expires_at: inDays(90) });

  async function create() {
    try { await assurance.createException(form); toast("Exception recorded and sealed"); setCreating(false); exceptions.reload(); }
    catch (e) { toast(e.message, "error"); }
  }
  async function revoke(id) {
    try { await assurance.revokeException(id); toast("Exception revoked"); exceptions.reload(); }
    catch (e) { toast(e.message, "error"); }
  }

  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  return (
    <div className="page-inner">
      <PageHeader title="Exceptions and policies"
        lede="An accepted failure is not a passing control. It is shown as excepted, owned by a named person, and expires on a date - at most twelve months out."
        actions={<>
          <Segmented label="Section" value={tab} onChange={setTab} options={[{ value: "exceptions", label: "Exceptions" }, { value: "policies", label: "Policies" }]} />
          {tab === "exceptions" && can("grc") && <button className="btn primary" onClick={() => setCreating(true)}><Plus size={16} />Record an exception</button>}
        </>} />

      {tab === "exceptions" ? (
        <Panel pad={false}><div style={{ padding: "16px 22px" }}>
          <Async result={exceptions} rows={6}>
            {(d) => (
              <Table rows={d.exceptions} rowKey={(x) => x.exception_id} columns={[
                { key: "t", label: "Exception", render: (x) => (
                  <div><div style={{ fontWeight: 500 }}>{x.title}</div>
                    <div className="muted" style={{ fontSize: 13, marginTop: 2, maxWidth: "70ch" }}>{x.reason}</div>
                    {x.compensating_control && <div className="faint" style={{ fontSize: 12.5, marginTop: 4 }}>Compensating control: {x.compensating_control}</div>}</div>) },
                { key: "s", label: "Applies to", width: 190, render: (x) => <div><Tag>{SCOPES[x.scope_type]}</Tag><div className="mono faint" style={{ marginTop: 4 }}>{x.scope_id}</div></div> },
                { key: "o", label: "Owner", width: 150, render: (x) => x.risk_owner },
                { key: "e", label: "Expires", width: 150, render: (x) => <div><StatePill state={EX_STATE[x.status]?.[0]} label={EX_STATE[x.status]?.[1]} />
                  <div className="faint" style={{ fontSize: 12, marginTop: 4 }}>{stamp(x.expires_at, "d MMM yyyy")}</div></div> },
                { key: "a", label: "", width: 90, align: "right", render: (x) => x.status === "active" && can("grc") &&
                  <button className="btn sm danger" onClick={() => revoke(x.exception_id)}>Revoke</button> },
              ]} />
            )}
          </Async>
        </div></Panel>
      ) : (
        <Panel pad={false}><div style={{ padding: "16px 22px" }}>
          <Async result={policies} rows={6}>
            {(d) => (
              <Table rows={d.policies} rowKey={(p) => p.policy_id} columns={[
                { key: "t", label: "Policy", render: (p) => <div><div style={{ fontWeight: 500 }}>{p.title}</div><div className="faint" style={{ fontSize: 12.5 }}>version {p.version} · approved by {p.approved_by || "—"}</div></div> },
                { key: "o", label: "Owner", width: 170, render: (p) => p.owner },
                { key: "c", label: "Governs", width: 260, render: (p) => <div className="row" style={{ flexWrap: "wrap", gap: 4 }}>{p.controls.map((c) => <Tag key={c}>{c}</Tag>)}</div> },
                { key: "r", label: "Review due", width: 150, render: (p) => {
                  const due = new Date(p.review_due); const soon = due - Date.now() < 30 * 86400000;
                  return <div><StatePill state={soon ? "at_risk" : "passing"} label={soon ? "Review soon" : "In date"} />
                    <div className="faint" style={{ fontSize: 12, marginTop: 4 }}>{since(p.review_due)}</div></div>; } },
              ]} />
            )}
          </Async>
        </div></Panel>
      )}

      <Modal open={creating} onClose={() => setCreating(false)} title="Record an exception"
             footer={<><button className="btn" onClick={() => setCreating(false)}>Cancel</button>
                      <button className="btn primary" disabled={!form.title || form.reason.length < 10 || !form.scope_id || !form.risk_owner} onClick={create}>Record and seal</button></>}>
        <div className="stack" style={{ gap: 12 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1.4fr", gap: 10 }}>
            <div className="field"><label htmlFor="es">Applies to</label>
              <select id="es" className="select" value={form.scope_type} onChange={set("scope_type")}>
                {Object.entries(SCOPES).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></div>
            <div className="field"><label htmlFor="ei">Identifier</label>
              <input id="ei" className="input mono" placeholder={form.scope_type === "control" ? "ISO27001:A.8.22" : form.scope_type === "asset" ? "10.10.9.14" : "TST-AM-002"} value={form.scope_id} onChange={set("scope_id")} /></div>
          </div>
          <div className="field"><label htmlFor="et">Title</label><input id="et" className="input" value={form.title} onChange={set("title")} /></div>
          <div className="field"><label htmlFor="er">Why the failure is accepted</label><textarea id="er" className="textarea" value={form.reason} onChange={set("reason")} /></div>
          <div className="field"><label htmlFor="ec">Compensating control (optional)</label><input id="ec" className="input" value={form.compensating_control} onChange={set("compensating_control")} /></div>
          <div style={{ display: "grid", gridTemplateColumns: "1.4fr 1fr", gap: 10 }}>
            <div className="field"><label htmlFor="eo">Risk owner</label><input id="eo" className="input" value={form.risk_owner} onChange={set("risk_owner")} /></div>
            <div className="field"><label htmlFor="ex">Expires</label><input id="ex" className="input" type="date" min={inDays(1)} max={inDays(366)} value={form.expires_at} onChange={set("expires_at")} /></div>
          </div>
        </div>
      </Modal>
    </div>
  );
}
