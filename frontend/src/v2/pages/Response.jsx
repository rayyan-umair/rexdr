/**
 * rexdr - Frontend
 * v2/pages/Response.jsx - Containment approvals and cases
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : Containment never runs on its own. Requests from playbooks wait
 *           here for a responder, who approves or rejects with a note; an
 *           executed action can be rolled back. Cases carry an owner, a
 *           status workflow, an SLA countdown, notes and a full timeline.
 *           Every decision and action is sealed in the evidence vault.
 *
 * --- Part of the REXDR platform. ---
 */

import { useState } from "react";
import { approvals, response } from "../../lib/api";
import { useSession } from "../session";
import {
  Async, Drawer, Empty, PageHeader, Panel, SectionLabel, SeverityPill, StatePill, Table,
  actionLabel, since, stamp, useAsync, useToast,
} from "../ui";

const CASE_STATES = ["open", "investigating", "contained", "eradicated", "closed"];
const APPROVAL_STATE = {
  pending: ["at_risk", "Awaiting decision"], executed: ["passing", "Executed"], rejected: ["not_assessed", "Rejected"],
  expired: ["failing", "Expired undecided"], failed: ["failing", "Execution failed"], rolled_back: ["excepted", "Rolled back"],
};

function sla(c) {
  if (c.status === "closed" || c.sla_remaining_minutes == null) return <span className="faint">—</span>;
  const m = c.sla_remaining_minutes;
  const text = m < 0 ? `${Math.round(-m / 60)}h overdue` : m < 120 ? `${m} min left` : `${Math.round(m / 60)}h left`;
  return <StatePill state={m < 0 ? "failing" : m < 120 ? "at_risk" : "passing"} label={text} />;
}

function CaseDrawer({ caseId, onClose, onChanged }) {
  const result = useAsync(() => (caseId ? response.case(caseId) : Promise.resolve(null)), [caseId]);
  const { can, user } = useSession();
  const toast = useToast();
  const [note, setNote] = useState("");

  async function update(body) {
    try { await approvals.updateCase(caseId, body); toast("Case updated"); result.reload(); onChanged(); }
    catch (e) { toast(e.message, "error"); }
  }
  async function addNote() {
    try { await approvals.addNote(caseId, note); setNote(""); toast("Note added and sealed"); result.reload(); }
    catch (e) { toast(e.message, "error"); }
  }

  const c = result.data;
  return (
    <Drawer open={!!caseId} onClose={onClose} subtitle={c && `Case ${c.case_id} · opened ${since(c.created_at)}`} title={c?.title || "Loading…"}
      actions={c && can("responder", "analyst") && c.status !== "closed" && <>
        <select className="select" style={{ width: 170 }} aria-label="Case status" value={c.status} onChange={(e) => update({ status: e.target.value })}>
          {CASE_STATES.map((s) => <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>)}
        </select>
        {c.owner !== user?.username && <button className="btn" onClick={() => update({ owner: user.username })}>Assign to me</button>}
      </>}>
      <Async result={result} rows={6}>
        {(c) => c && (
          <>
            <div className="row" style={{ gap: 10, flexWrap: "wrap" }}>
              <SeverityPill severity={c.severity} /> {sla(c)}
              <span className="muted">Entity <strong style={{ color: "var(--ink)" }}>{c.entity_id}</strong></span>
              <span className="muted">Owner <strong style={{ color: "var(--ink)" }}>{c.owner || "unassigned"}</strong></span>
            </div>

            {c.approvals?.length > 0 && (<>
              <SectionLabel>Containment</SectionLabel>
              <div className="stack" style={{ gap: 8 }}>
                {c.approvals.map((a) => (
                  <div key={a.approval_id} className="glass row" style={{ padding: "10px 14px", borderRadius: 12 }}>
                    <div style={{ flex: 1 }}><strong>{actionLabel(a.action_type)}</strong> <span className="muted">for {a.entity_id}</span>
                      {a.decided_by && <div className="faint" style={{ fontSize: 12 }}>{a.status === "rejected" ? "Rejected" : "Approved"} by {a.decided_by} {since(a.decided_at)}</div>}</div>
                    <StatePill state={APPROVAL_STATE[a.status]?.[0]} label={APPROVAL_STATE[a.status]?.[1]} />
                  </div>
                ))}
              </div>
            </>)}

            <SectionLabel>Timeline</SectionLabel>
            <ol style={{ listStyle: "none", borderLeft: "1px solid var(--hairline-strong)", marginLeft: 6 }}>
              {(c.timeline || []).map((t) => (
                <li key={t.event_id} style={{ position: "relative", padding: "0 0 14px 18px" }}>
                  <span style={{ position: "absolute", left: -4, top: 6, width: 7, height: 7, borderRadius: "50%", background: "var(--accent)" }} />
                  <div style={{ fontSize: 13.5 }}>{t.summary}</div>
                  <div className="faint" style={{ fontSize: 12 }}>{t.actor} · {stamp(t.ts)}</div>
                </li>
              ))}
            </ol>

            <SectionLabel>Notes</SectionLabel>
            {(c.notes || []).map((n) => (
              <div key={n.note_id} className="glass" style={{ padding: "12px 14px", borderRadius: 12, marginBottom: 8 }}>
                <div style={{ fontSize: 13.5 }}>{n.body}</div>
                <div className="faint" style={{ fontSize: 12, marginTop: 4 }}>{n.author} · {since(n.created_at)}</div>
              </div>
            ))}
            {can("responder", "analyst") && (
              <div className="stack" style={{ marginTop: 8 }}>
                <textarea className="textarea" aria-label="New note" placeholder="Add a finding, decision or next step" value={note} onChange={(e) => setNote(e.target.value)} />
                <div><button className="btn" disabled={!note.trim()} onClick={addNote}>Add note</button></div>
              </div>
            )}
          </>
        )}
      </Async>
    </Drawer>
  );
}

export default function Response() {
  const pending = useAsync(() => approvals.list(), []);
  const cases = useAsync(() => response.cases(100), []);
  const { can } = useSession();
  const toast = useToast();
  const [notes, setNotes] = useState({});
  const [selected, setSelected] = useState(null);

  async function decide(a, approve) {
    try {
      const r = approve ? await approvals.approve(a.approval_id, notes[a.approval_id]) : await approvals.reject(a.approval_id, notes[a.approval_id]);
      toast(approve ? (r.result || "Approved and executed") : "Request rejected");
      pending.reload(); cases.reload();
    } catch (e) { toast(e.message, "error"); }
  }
  async function rollback(a) {
    try { const r = await approvals.rollback(a.approval_id); toast(r.result); pending.reload(); }
    catch (e) { toast(e.message, "error"); }
  }

  return (
    <div className="page-inner">
      <PageHeader title="Response"
        lede="Playbooks propose containment; a responder decides. The person who requested an action can never approve it, and every decision is sealed as evidence." />

      <Panel title="Awaiting a decision">
        <Async result={pending} rows={3}>
          {(d) => {
            const open = d.approvals.filter((a) => a.status === "pending");
            return open.length ? (
              <div className="stack" style={{ gap: 12 }}>
                {open.map((a) => (
                  <div key={a.approval_id} className="glass raised approval-card">
                    <div>
                      <div className="serif" style={{ fontSize: 24, lineHeight: 1.15 }}>{actionLabel(a.action_type)} for {a.entity_id}</div>
                      <div className="muted" style={{ fontSize: 13.5, marginTop: 4 }}>{a.reason}</div>
                      <div className="faint" style={{ fontSize: 12.5, marginTop: 6 }}>
                        Requested by {a.requested_by} {since(a.requested_at)} · expires {since(a.expires_at)} · {a.reversible ? "can be rolled back" : "cannot be rolled back"}
                      </div>
                    </div>
                    {can("responder") ? (
                      <div className="stack" style={{ gap: 8 }}>
                        <input className="input" placeholder="Decision note (recorded)" aria-label="Decision note"
                               value={notes[a.approval_id] || ""} onChange={(e) => setNotes({ ...notes, [a.approval_id]: e.target.value })} />
                        <div className="row"><button className="btn primary" style={{ flex: 1 }} onClick={() => decide(a, true)}>Approve and run</button>
                          <button className="btn" onClick={() => decide(a, false)}>Reject</button></div>
                      </div>
                    ) : <div className="muted" style={{ alignSelf: "center" }}>A responder must decide this request.</div>}
                  </div>
                ))}
              </div>
            ) : <Empty title="No containment is waiting" body="New requests appear here when a playbook matches a high or critical attack chain." />;
          }}
        </Async>
      </Panel>

      <div className="grid cols-12" style={{ marginTop: 18 }}>
        <Panel className="span-8" title="Cases" pad={false}>
          <div style={{ padding: "4px 22px 16px" }}>
            <Async result={cases} rows={6}>
              {(d) => (
                <Table rows={d.cases} rowKey={(c) => c.case_id} onRowClick={(c) => setSelected(c.case_id)} columns={[
                  { key: "t", label: "Case", render: (c) => <div><div style={{ fontWeight: 500 }}>{c.title}</div><div className="faint" style={{ fontSize: 12.5 }}>{c.entity_id} · {since(c.created_at)}</div></div> },
                  { key: "sev", label: "Severity", width: 110, render: (c) => <SeverityPill severity={c.severity} /> },
                  { key: "s", label: "Status", width: 120, render: (c) => <span className="muted">{c.status}</span> },
                  { key: "o", label: "Owner", width: 110, render: (c) => c.owner || <span className="faint">—</span> },
                  { key: "sla", label: "SLA", width: 140, render: sla },
                ]} />
              )}
            </Async>
          </div>
        </Panel>
        <Panel className="span-4" title="Decision history">
          <Async result={pending} rows={4}>
            {(d) => {
              const done = d.approvals.filter((a) => a.status !== "pending");
              return done.length ? (
                <div className="stack" style={{ gap: 12 }}>
                  {done.map((a) => (
                    <div key={a.approval_id}>
                      <div className="row" style={{ justifyContent: "space-between" }}>
                        <strong style={{ fontSize: 13.5 }}>{actionLabel(a.action_type)}</strong>
                        <StatePill state={APPROVAL_STATE[a.status]?.[0]} label={APPROVAL_STATE[a.status]?.[1]} />
                      </div>
                      <div className="faint" style={{ fontSize: 12.5 }}>{a.entity_id} · by {a.decided_by || "nobody"} {since(a.decided_at || a.expires_at)}</div>
                      {a.decision_note && <div className="muted" style={{ fontSize: 12.5, marginTop: 2 }}>“{a.decision_note}”</div>}
                      {a.status === "executed" && a.reversible && can("responder") &&
                        <button className="btn sm" style={{ marginTop: 6 }} onClick={() => rollback(a)}>Roll back</button>}
                    </div>
                  ))}
                </div>
              ) : <div className="muted">No decisions yet.</div>;
            }}
          </Async>
        </Panel>
      </div>
      <CaseDrawer caseId={selected} onClose={() => setSelected(null)} onChanged={cases.reload} />
    </div>
  );
}
