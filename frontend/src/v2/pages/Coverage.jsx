/**
 * rexdr - Frontend
 * v2/pages/Coverage.jsx - Measured ATT&CK coverage and detection validation
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : Coverage is measured, never declared: a technique counts as
 *           covered only when a detection for it has fired during a lab
 *           emulation or replay. This page shows the technique map by
 *           tactic and lets a responder run validation tests - live
 *           emulation requires confirming that the targets are the lab.
 *
 * --- Part of the REXDR platform. ---
 */

import { useMemo, useState } from "react";
import { Play } from "lucide-react";
import { assurance, validation } from "../../lib/api";
import { useSession } from "../session";
import { Async, Modal, PageHeader, Panel, StatePill, Table, since, useAsync, useToast } from "../ui";

const TECH_STATE = {
  validated: ["passing", "Validated"], stale: ["at_risk", "Validation expired"],
  failed: ["failing", "Did not fire"], untested: ["not_assessed", "Never tested"],
};

export default function Coverage() {
  const coverage = useAsync(() => assurance.coverage(), []);
  const tests = useAsync(() => validation.tests(), []);
  const { can } = useSession();
  const toast = useToast();
  const [confirm, setConfirm] = useState(null);
  const [labConfirmed, setLabConfirmed] = useState(false);

  const byTactic = useMemo(() => {
    const map = new Map();
    for (const t of coverage.data?.techniques || []) {
      if (!map.has(t.tactic)) map.set(t.tactic, []);
      map.get(t.tactic).push(t);
    }
    return [...map.entries()].sort((a, b) => b[1].length - a[1].length);
  }, [coverage.data]);

  async function run(ids) {
    try {
      const r = await validation.run(ids, labConfirmed);
      toast(r.blocked?.length ? `${r.queued.length} queued, ${r.blocked.length} blocked: ${r.blocked[0].reason}` : `${r.queued.length} validation run(s) queued`);
      setConfirm(null);
      setLabConfirmed(false);
      tests.reload();
    } catch (e) { toast(e.message, "error"); }
  }

  return (
    <div className="page-inner">
      <PageHeader title="Detection coverage"
        lede="A technique counts as covered only when one of its detections has fired during a safe lab emulation or replay. Declared coverage is not shown here."
        actions={can("responder") && <button className="btn primary" onClick={() => setConfirm(tests.data?.tests.map((t) => t.id) || [])}><Play size={15} />Run all validations</button>} />

      <Async result={coverage} rows={6}>
        {(c) => (
          <div className="grid cols-12" style={{ marginBottom: 18 }}>
            {Object.entries(TECH_STATE).map(([key, [state, label]]) => (
              <div key={key} className="glass panel span-3">
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <StatePill state={state} label={label} />
                </div>
                <div className="serif num" style={{ fontSize: 44, lineHeight: 1, marginTop: 14 }}>{c.summary[key] ?? 0}</div>
                <div className="faint" style={{ fontSize: 12.5 }}>ATT&CK techniques</div>
              </div>
            ))}
          </div>
        )}
      </Async>

      <Panel title="Techniques by tactic" note="Hover a technique to see the detections behind it.">
        <Async result={coverage} rows={6}>
          {() => (
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(210px, 1fr))", gap: 14 }}>
              {byTactic.map(([tactic, items]) => (
                <div key={tactic}>
                  <div style={{ fontSize: 12.5, fontWeight: 600, marginBottom: 8 }}>{tactic}</div>
                  <div className="stack" style={{ gap: 6 }}>
                    {items.map((t) => {
                      const [state] = TECH_STATE[t.state];
                      return (
                        <div key={t.technique} className="glass" title={t.detections.map((d) => `${d.code} ${d.title}: ${d.validation}`).join("\n")}
                             style={{ padding: "9px 11px", borderRadius: 10, borderLeft: `3px solid var(--state-${state === "at_risk" ? "atrisk" : state === "not_assessed" ? "none" : state})` }}>
                          <div className="row" style={{ justifyContent: "space-between" }}>
                            <span className="mono" style={{ fontWeight: 500 }}>{t.technique}</span>
                            <span className="faint" style={{ fontSize: 11.5 }}>{t.detections.length} detection{t.detections.length > 1 ? "s" : ""}</span>
                          </div>
                          <div className="muted" style={{ fontSize: 12.5, marginTop: 2, lineHeight: 1.35 }}>{t.detections[0].title}</div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          )}
        </Async>
      </Panel>

      <Panel title="Validation tests" note="Signed test content only. Live emulation touches lab hosts listed in lab.yaml and nothing else." style={{ marginTop: 18 }}>
        <Async result={tests} rows={8}>
          {(t) => (
            <Table rows={t.tests} rowKey={(x) => x.id} columns={[
              { key: "id", label: "Test", width: 150, render: (x) => <span className="mono">{x.id}</span> },
              { key: "d", label: "Proves", render: (x) => <div><div>{x.description}</div><div className="faint" style={{ fontSize: 12 }}>{x.technique} · {x.method === "replay" ? "Replay, touches no host" : x.method === "operator" ? "Operator-performed in the lab" : "Automated lab emulation"}</div></div> },
              { key: "last", label: "Last result", width: 210, render: (x) => x.last ? (
                <div><StatePill state={x.last.status === "passed" ? "passing" : "failing"} label={x.last.status === "passed" ? `Fired in ${Math.round(x.last.detection_latency_s)}s` : "Did not fire"} />
                  <div className="faint" style={{ fontSize: 12, marginTop: 4 }}>{since(x.last.finished_at)}</div></div>) : <StatePill state="not_assessed" label="Never run" /> },
              { key: "run", label: "", width: 70, align: "right", render: (x) => can("responder") && (
                <button className="btn sm" disabled={!x.signed} title={x.signed ? "Run" : "Unsigned content cannot run"} onClick={() => setConfirm([x.id])}>Run</button>) },
            ]} />
          )}
        </Async>
      </Panel>

      <Modal open={!!confirm} onClose={() => setConfirm(null)} title="Run validation"
        footer={<>
          <button className="btn" onClick={() => setConfirm(null)}>Cancel</button>
          <button className="btn primary" onClick={() => run(confirm)}>Run {confirm?.length} test{confirm?.length === 1 ? "" : "s"}</button>
        </>}>
        <p className="muted">Replay tests touch no host. Emulation tests generate attack-like activity against the lab hosts in
          lab.yaml - failed logons, scans, beacons and test services - and clean up afterwards.</p>
        <label className="row" style={{ marginTop: 16, gap: 10, alignItems: "flex-start", cursor: "pointer" }}>
          <input type="checkbox" checked={labConfirmed} onChange={(e) => setLabConfirmed(e.target.checked)} style={{ marginTop: 3 }} />
          <span>I confirm every emulation target is in the isolated validation lab, not production.</span>
        </label>
      </Modal>
    </div>
  );
}
