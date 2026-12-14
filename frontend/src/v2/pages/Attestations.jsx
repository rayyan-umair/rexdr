/**
 * rexdr - Frontend
 * v2/pages/Attestations.jsx - Manual evidence that machines cannot collect
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : The controls a test cannot reach - training, screening,
 *           supplier reviews, restore tests - as a task list with owners,
 *           cadences and due states. Submitting uploads the proof, seals it
 *           in the vault and starts its validity period; a different person
 *           approves it.
 *
 * --- Part of the REXDR platform. ---
 */

import { useState } from "react";
import { Upload } from "lucide-react";
import { assurance } from "../../lib/api";
import { useSession } from "../session";
import { Async, Modal, PageHeader, Panel, StatePill, Table, Tag, since, useAsync, useToast } from "../ui";

const STATE = { overdue: ["failing", "Overdue"], due: ["at_risk", "Due"], current: ["passing", "Current"] };
const OWNERS = { grc: "GRC", responder: "Incident response" };

export default function Attestations() {
  const result = useAsync(() => assurance.attestations(), []);
  const { can } = useSession();
  const toast = useToast();
  const [open, setOpen] = useState(null);
  const [notes, setNotes] = useState("");
  const [files, setFiles] = useState([]);
  const [busy, setBusy] = useState(false);

  async function submit() {
    setBusy(true);
    const data = new FormData();
    data.append("notes", notes);
    [...files].forEach((f) => data.append("files", f));
    try {
      const r = await assurance.submitAttestation(open.id, data);
      toast(`Evidence sealed. Valid until ${String(r.valid_until).slice(0, 10)}.`);
      setOpen(null); setNotes(""); setFiles([]); result.reload();
    } catch (e) { toast(e.message, "error"); } finally { setBusy(false); }
  }

  return (
    <div className="page-inner">
      <PageHeader title="Attestations"
        lede="Evidence a machine cannot collect. When one lapses, every control it supports shows as at risk - never silently green." />
      <Panel pad={false}>
        <div style={{ padding: "16px 22px" }}>
          <Async result={result} rows={8}>
            {(d) => (
              <Table rows={d.attestations} rowKey={(a) => a.id} columns={[
                { key: "n", label: "Evidence", render: (a) => (
                  <div><div style={{ fontWeight: 500 }}>{a.name}</div><div className="faint" style={{ fontSize: 12.5 }}>{a.proof}</div></div>) },
                { key: "o", label: "Owner", width: 150, render: (a) => <span className="muted">{OWNERS[a.owner_role] || a.owner_role}</span> },
                { key: "c", label: "Cadence", width: 120, render: (a) => <span className="muted">every {a.every_days} days</span> },
                { key: "ctl", label: "Controls", width: 110, render: (a) => <Tag>{a.controls.length} controls</Tag> },
                { key: "s", label: "State", width: 200, render: (a) => (
                  <div><StatePill state={STATE[a.state]?.[0]} label={STATE[a.state]?.[1]} />
                    <div className="faint" style={{ fontSize: 12, marginTop: 4 }}>{a.detail}</div></div>) },
                { key: "go", label: "", width: 120, align: "right", render: (a) => can("grc", "responder", "analyst") && (
                  <button className={`btn sm ${a.state !== "current" ? "primary" : ""}`} onClick={() => setOpen(a)}><Upload size={14} />Submit</button>) },
              ]} />
            )}
          </Async>
        </div>
      </Panel>

      <Modal open={!!open} onClose={() => setOpen(null)} title={open?.name || ""}
             footer={<><button className="btn" onClick={() => setOpen(null)}>Cancel</button>
                      <button className="btn primary" disabled={busy || notes.length < 5} onClick={submit}>{busy ? "Sealing…" : "Submit and seal"}</button></>}>
        <p className="muted" style={{ marginBottom: 14 }}>Required: {open?.proof}</p>
        <div className="field"><label htmlFor="an">What this evidence shows</label>
          <textarea id="an" className="textarea" value={notes} onChange={(e) => setNotes(e.target.value)}
                    placeholder="For example: Q4 completion report from the LMS, 412 of 412 active staff completed." /></div>
        <div className="field" style={{ marginTop: 12 }}><label htmlFor="af">Files (up to 25 MB each)</label>
          <input id="af" className="input" type="file" multiple onChange={(e) => setFiles(e.target.files)} style={{ paddingTop: 7 }} /></div>
        {open?.submissions?.[0] && <p className="faint" style={{ fontSize: 12.5, marginTop: 12 }}>
          Last submitted by {open.submissions[0].submitted_by} {since(open.submissions[0].submitted_at)}.</p>}
      </Modal>
    </div>
  );
}
