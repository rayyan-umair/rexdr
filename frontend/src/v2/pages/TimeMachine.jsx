/**
 * rexdr - Frontend
 * v2/pages/TimeMachine.jsx - Control posture as of any past date
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : Rebuilds the framework's posture from the evidence the vault
 *           held on a chosen date - not from today's data - and shows what
 *           has changed since. By default only evidence recorded by that
 *           date counts, so hindsight can never pass for foresight;
 *           backfilled evidence can be included and is then flagged late.
 *
 * --- Part of the REXDR platform. ---
 */

import { useMemo, useState } from "react";
import { assurance } from "../../lib/api";
import ControlDrawer from "../ControlDrawer";
import Mosaic, { Legend } from "../Mosaic";
import { Async, PageHeader, Panel, Segmented, StatePill, Table, useAsync } from "../ui";

const DAY = 86400000;

export default function TimeMachine() {
  const [daysBack, setDaysBack] = useState(30);
  const [framework, setFramework] = useState("ISO27001");
  const [includeLate, setIncludeLate] = useState(false);
  const [selected, setSelected] = useState(null);
  const at = useMemo(() => new Date(Date.now() - daysBack * DAY), [daysBack]);
  const result = useAsync(() => assurance.asOf(at.toISOString(), framework, includeLate || undefined), [daysBack, framework, includeLate]);

  return (
    <div className="page-inner">
      <PageHeader title="Time Machine"
        lede="See the posture exactly as the evidence stood on a past date, and what has changed since. Auditors use this to test a whole period, not a single day."
        actions={<Segmented label="Framework" value={framework} onChange={setFramework}
                            options={[{ value: "ISO27001", label: "ISO 27001" }, { value: "CSF", label: "NIST CSF 2.0" }]} />} />

      <Panel>
        <div className="row" style={{ gap: 24, flexWrap: "wrap" }}>
          <div style={{ minWidth: 240 }}>
            <div className="faint" style={{ fontSize: 12.5 }}>Posture as of</div>
            <div className="serif" style={{ fontSize: 34, lineHeight: 1.1 }}>
              {at.toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" })}
            </div>
            <div className="faint" style={{ fontSize: 12.5 }}>{daysBack === 0 ? "today" : `${daysBack} days ago`}</div>
          </div>
          <div style={{ flex: 1, minWidth: 280 }}>
            <input type="range" min={0} max={365} value={daysBack} aria-label="Days before today"
                   onChange={(e) => setDaysBack(Number(e.target.value))}
                   style={{ width: "100%", accentColor: "var(--accent)", direction: "rtl" }} />
            <div className="row faint" style={{ justifyContent: "space-between", fontSize: 12 }}><span>One year ago</span><span>Today</span></div>
          </div>
          <label className="row" style={{ gap: 8, cursor: "pointer", fontSize: 13 }}>
            <input type="checkbox" checked={includeLate} onChange={(e) => setIncludeLate(e.target.checked)} />
            Include evidence recorded later
          </label>
        </div>
      </Panel>

      <Async result={result} rows={8}>
        {(r) => (
          <div className="grid cols-12" style={{ marginTop: 18 }}>
            <Panel className="span-4" title="Readiness then and now">
              <div className="row" style={{ gap: 26, alignItems: "flex-end" }}>
                <div><div className="serif num" style={{ fontSize: 52, lineHeight: 1 }}>{r.score}%</div><div className="faint">then</div></div>
                <div><div className="serif num muted" style={{ fontSize: 34, lineHeight: 1 }}>{r.score_now}%</div><div className="faint">now</div></div>
              </div>
              <p className="muted" style={{ marginTop: 14 }}>
                {r.changed_since.length ? `${r.changed_since.length} control${r.changed_since.length > 1 ? "s have" : " has"} changed state since this date.` : "No control has changed state since this date."}
              </p>
              <div style={{ marginTop: 16 }}><Legend counts={r.counts} /></div>
            </Panel>
            <Panel className="span-8" title="The framework on that date">
              <Mosaic controls={r.controls} onSelect={(c) => setSelected(c.uid)} />
            </Panel>
            <Panel className="span-12" title="What changed since">
              <Table rows={r.changed_since} rowKey={(c) => c.uid} onRowClick={(c) => setSelected(c.uid)}
                empty={<div className="muted" style={{ padding: 12 }}>Every control is in the same state today.</div>}
                columns={[
                  { key: "ref", label: "Control", width: 100, render: (c) => <strong>{c.ref}</strong> },
                  { key: "t", label: "Summary", render: (c) => c.title },
                  { key: "then", label: "Then", width: 150, render: (c) => <StatePill state={c.then} /> },
                  { key: "now", label: "Now", width: 150, render: (c) => <StatePill state={c.now} /> },
                ]} />
            </Panel>
          </div>
        )}
      </Async>
      <ControlDrawer uid={selected} onClose={() => setSelected(null)} onOpenControl={setSelected} />
    </div>
  );
}
