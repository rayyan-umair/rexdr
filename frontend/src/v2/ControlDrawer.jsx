/**
 * rexdr - Frontend
 * v2/ControlDrawer.jsx - One control: is it working, and what is the proof?
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : Answers the platform's central question for a single control:
 *           its state and why, every test and attestation behind it with
 *           its latest result, the detections that evidence it, accepted
 *           exceptions, linked policies, sealed evidence records with their
 *           hashes, and the equivalent controls in other frameworks.
 *           GRC users can re-run an automated test from here.
 *
 * --- Part of the REXDR platform. ---
 */

import { useState } from "react";
import { RotateCw } from "lucide-react";
import { assurance } from "../lib/api";
import { useSession } from "./session";
import {
  Async, Drawer, Empty, SectionLabel, StatePill, Table, Tag, shortHash, since, useAsync, useToast,
} from "./ui";

const TEST_STATE = {
  pass: ["passing", "Pass"], current: ["passing", "Current"], fail: ["failing", "Fail"], overdue: ["at_risk", "Overdue"],
  due: ["at_risk", "Due"], stale: ["at_risk", "Stale"], no_data: ["not_assessed", "No data"], not_run: ["not_assessed", "Not run"],
  error: ["failing", "Error"],
};

export default function ControlDrawer({ uid, onClose, onOpenControl }) {
  const result = useAsync(() => (uid ? assurance.control(uid) : Promise.resolve(null)), [uid]);
  const { can } = useSession();
  const toast = useToast();
  const [running, setRunning] = useState(null);

  async function rerun(testId) {
    setRunning(testId);
    try {
      const r = await assurance.runTest(testId);
      toast(`${testId} ran: ${r.summary || r.status}`);
      result.reload();
    } catch (e) { toast(e.message, "error"); } finally { setRunning(null); }
  }

  const c = result.data;
  return (
    <Drawer open={!!uid} onClose={onClose}
            subtitle={c ? `${c.framework} · ${c.group} ${c.group_title}` : "Control"}
            title={c ? `${c.ref}  ${c.title}` : "Loading…"}>
      <Async result={result} rows={6}>
        {(c) => c && (
          <>
            <div className="glass" style={{ padding: 16, borderRadius: 12, display: "flex", gap: 14, alignItems: "flex-start" }}>
              <StatePill state={c.state} />
              <div className="muted" style={{ fontSize: 13.5 }}>{c.reason}</div>
            </div>

            <SectionLabel>Tests and attestations</SectionLabel>
            {c.tests.length ? (
              <div className="stack" style={{ gap: 8 }}>
                {c.tests.map((t) => {
                  const [state, label] = TEST_STATE[t.state] || ["not_assessed", t.state];
                  return (
                    <div key={t.id} className="glass" style={{ padding: "12px 14px", borderRadius: 12 }}>
                      <div className="row">
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <div style={{ fontWeight: 600, fontSize: 13.5 }}>{t.name}</div>
                          <div className="faint" style={{ fontSize: 12 }}>
                            {t.id} · {t.kind === "attestation" ? `Attestation every ${t.every_days} days` :
                              t.kind === "validation" ? "Detection validation" : `Automated every ${t.every_minutes} min`}
                            {t.finished_at && ` · ${since(t.finished_at)}`}
                          </div>
                        </div>
                        <StatePill state={state} label={label} />
                        {can("grc") && t.kind !== "attestation" && (
                          <button className="btn icon sm ghost" aria-label={`Run ${t.id} now`} title="Run now"
                                  disabled={running === t.id} onClick={() => rerun(t.id)}>
                            <RotateCw size={15} className={running === t.id ? "spin" : ""} />
                          </button>
                        )}
                      </div>
                      {t.detail && <div className="muted" style={{ fontSize: 13, marginTop: 6 }}>{t.detail}</div>}
                      {t.evidence_id && <div className="mono faint" style={{ marginTop: 6 }}>evidence {t.evidence_id}</div>}
                    </div>
                  );
                })}
              </div>
            ) : <Empty title="No REXDR test covers this control" body="Evidence for it has to come from another source, or you can mark it not applicable in the Statement of Applicability." />}

            {c.detections.length > 0 && (<>
              <SectionLabel>Detections that evidence it</SectionLabel>
              <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>
                {c.detections.map((d) => <Tag key={d.code}>{d.code} · {d.technique}</Tag>)}
              </div>
            </>)}

            {c.exceptions.length > 0 && (<>
              <SectionLabel>Accepted exceptions</SectionLabel>
              {c.exceptions.map((e) => (
                <div key={e.exception_id} className="muted" style={{ fontSize: 13.5 }}>
                  <strong style={{ color: "var(--ink)" }}>{e.title}</strong> - owned by {e.risk_owner}, expires {String(e.expires_at).slice(0, 10)}
                </div>
              ))}
            </>)}

            {c.policies.length > 0 && (<>
              <SectionLabel>Governing policies</SectionLabel>
              {c.policies.map((p) => <div key={p.policy_id} style={{ fontSize: 13.5 }}>{p.title} v{p.version} <span className="faint">· review due {p.review_due}</span></div>)}
            </>)}

            <SectionLabel>Sealed evidence</SectionLabel>
            <Table rows={c.evidence} rowKey={(e) => e.evidence_id}
              empty={<Empty title="No evidence recorded yet" body="Records appear here as soon as a mapped test runs." />}
              columns={[
                { key: "seq", label: "Seq", render: (e) => <span className="num">{e.seq}</span> },
                { key: "kind", label: "Record", render: (e) => <span>{e.kind.replace("_", " ")} <span className="faint">{e.subject}</span></span> },
                { key: "hash", label: "Record hash", render: (e) => <span className="mono faint">{shortHash(e.record_hash)}</span> },
                { key: "when", label: "Recorded", render: (e) => <span className="faint">{since(e.recorded_at)}</span> },
              ]} />

            {c.crosswalk.length > 0 && (<>
              <SectionLabel>The same evidence also satisfies</SectionLabel>
              <div className="stack" style={{ gap: 6 }}>
                {c.crosswalk.map((x) => (
                  <button key={x.uid} className="btn ghost sm" style={{ justifyContent: "flex-start", height: "auto", padding: "6px 8px" }}
                          onClick={() => onOpenControl?.(x.uid)}>
                    <span style={{ fontWeight: 600 }}>{x.framework} {x.ref}</span>
                    <span className="muted" style={{ fontWeight: 400 }}>{x.title}</span>
                  </button>
                ))}
              </div>
            </>)}
          </>
        )}
      </Async>
    </Drawer>
  );
}
