/**
 * rexdr - Frontend
 * v2/pages/Controls.jsx - The control library with live health
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : Browse every control of a framework by state, domain or text,
 *           as the mosaic or as a table, and open any control to see the
 *           tests, detections and sealed evidence behind its state.
 *
 * --- Part of the REXDR platform. ---
 */

import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import { assurance } from "../../lib/api";
import { STATES } from "../../design/tokens";
import ControlDrawer from "../ControlDrawer";
import Mosaic from "../Mosaic";
import { Async, PageHeader, Panel, Segmented, StatePill, Table, useAsync } from "../ui";

export default function Controls() {
  const frameworks = useAsync(() => assurance.frameworks(), []);
  const [framework, setFramework] = useState("ISO27001");
  const [state, setState] = useState("");
  const [query, setQuery] = useState("");
  const [view, setView] = useState("table");
  const [selected, setSelected] = useState(null);
  const result = useAsync(() => assurance.controls(framework), [framework]);

  const rows = useMemo(() => (result.data?.controls || []).filter((c) =>
    (!state || c.state === state) && (!query || `${c.ref} ${c.title} ${c.group_title}`.toLowerCase().includes(query.toLowerCase()))),
  [result.data, state, query]);

  const ORDER = ["ISO27001", "CSF", "NIST80053", "SOC2", "PCI4", "CIS8"];
  const fwOptions = [...(frameworks.data?.frameworks || [])].sort((a, b) => ORDER.indexOf(a.id) - ORDER.indexOf(b.id)).map((f) => ({ value: f.id, label: f.id === "ISO27001" ? "ISO 27001" : f.id === "CSF" ? "NIST CSF 2.0" : f.id === "NIST80053" ? "800-53" : f.id === "PCI4" ? "PCI DSS" : f.id === "SOC2" ? "SOC 2" : f.id }));

  return (
    <div className="page-inner">
      <PageHeader title="Controls"
        lede="Every control is judged by tests, not declarations. A control passes only when every test and attestation mapped to it is current and passing."
        actions={fwOptions.length > 0 && <Segmented label="Framework" value={framework} onChange={(v) => { setFramework(v); setState(""); }} options={fwOptions} />} />

      <Panel pad={false}>
        <div className="row" style={{ padding: "16px 20px", gap: 8, flexWrap: "wrap", borderBottom: "1px solid var(--hairline)" }}>
          <button className="chip" onClick={() => setState("")} style={{ cursor: "pointer", border: 0,
                  background: !state ? "var(--accent-wash)" : undefined, color: !state ? "var(--accent)" : undefined }}>
            All <span className="num">{result.data?.controls.length ?? ""}</span>
          </button>
          {["failing", "at_risk", "not_assessed", "excepted", "passing"].map((s) => (
            <button key={s} className="chip" onClick={() => setState(s === state ? "" : s)}
                    style={{ cursor: "pointer", border: 0, background: state === s ? STATES[s].wash : undefined, color: state === s ? STATES[s].color : undefined }}>
              <span className="dot" style={{ color: STATES[s].color }} />{STATES[s].label}
              <span className="num">{result.data?.counts?.[s] ?? ""}</span>
            </button>
          ))}
          <div className="spacer" />
          <div style={{ position: "relative", width: 280 }}>
            <Search size={15} style={{ position: "absolute", left: 11, top: 11, color: "var(--ink-3)" }} />
            <input className="input" placeholder="Search controls" aria-label="Search controls" value={query}
                   onChange={(e) => setQuery(e.target.value)} style={{ paddingLeft: 34 }} />
          </div>
          <Segmented label="View" value={view} onChange={setView} options={[{ value: "table", label: "Table" }, { value: "mosaic", label: "Mosaic" }]} />
        </div>
        <div style={{ padding: "8px 20px 16px" }}>
          <Async result={result} rows={10}>
            {() => view === "mosaic" ? <div style={{ paddingTop: 12 }}><Mosaic controls={rows} onSelect={(c) => setSelected(c.uid)} /></div> : (
              <Table rows={rows} rowKey={(c) => c.uid} onRowClick={(c) => setSelected(c.uid)} columns={[
                { key: "ref", label: "Control", width: 100, render: (c) => <strong className="num">{c.ref}</strong> },
                { key: "title", label: "Summary", render: (c) => (
                  <div><div>{c.title}</div><div className="faint" style={{ fontSize: 12.5, marginTop: 2 }}>{c.reason}</div></div>) },
                { key: "group", label: "Domain", width: 200, render: (c) => <span className="muted">{c.group_title}</span> },
                { key: "tests", label: "Tests", align: "right", width: 70, render: (c) => <span className="num muted">{c.tests}</span> },
                { key: "state", label: "State", width: 140, render: (c) => <StatePill state={c.state} /> },
              ]} />
            )}
          </Async>
        </div>
      </Panel>
      <ControlDrawer uid={selected} onClose={() => setSelected(null)} onOpenControl={setSelected} />
    </div>
  );
}
