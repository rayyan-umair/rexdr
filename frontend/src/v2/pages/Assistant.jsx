/**
 * rexdr - Frontend
 * v2/pages/Assistant.jsx - Guarded AI assistance
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : Two tools, both read-only. The auditor simulator lists what an
 *           auditor would likely flag today; only findings that cite real
 *           controls survive, and rejected claims are shown, not hidden.
 *           Questions in plain language become a checked, read-only query
 *           whose SQL is always displayed beside the answer.
 *
 * --- Part of the REXDR platform. ---
 */

import { useState } from "react";
import { Sparkles } from "lucide-react";
import { ai } from "../../lib/api";
import { Async, Empty, PageHeader, Panel, Segmented, StatePill, Table, useAsync, useToast } from "../ui";

const SEV = { major: "failing", minor: "at_risk", observation: "not_assessed" };
const EXAMPLES = ["Which hosts have more than one open critical detection?", "How many open detections by severity?",
                  "Which controls are failing in ISO 27001?", "Which cases are past their SLA?"];

export default function Assistant() {
  const status = useAsync(() => ai.status(), []);
  const toast = useToast();
  const [framework, setFramework] = useState("ISO27001");
  const [sim, setSim] = useState(null);
  const [simBusy, setSimBusy] = useState(false);
  const [question, setQuestion] = useState("");
  const [answer, setAnswer] = useState(null);
  const [askBusy, setAskBusy] = useState(false);

  async function simulate() {
    setSimBusy(true);
    try { setSim(await ai.simulator(framework)); } catch (e) { toast(e.message, "error"); } finally { setSimBusy(false); }
  }
  async function ask(q = question) {
    if (!q.trim()) return;
    setQuestion(q); setAskBusy(true);
    try { setAnswer(await ai.ask(q)); } catch (e) { toast(e.message, "error"); } finally { setAskBusy(false); }
  }

  const findings = sim ? [...(sim.ai_findings || []), ...(sim.findings || [])] : [];
  return (
    <div className="page-inner">
      <PageHeader title="Assistant"
        lede="AI proposes, people decide, evidence settles it. The assistant never acts, every prompt and answer is logged and sealed, and compliance claims without real citations are removed."
        actions={<Async result={status} rows={1}>{(s) => (
          <span className="chip tinted" style={{ color: s.configured ? "var(--state-passing)" : "var(--ink-2)" }}>
            <span className="dot" />{s.configured ? `${s.provider} · ${s.model}${s.self_hosted ? " · self-hosted" : ""}` : "No model configured: rules only"}
          </span>)}</Async>} />

      <div className="grid cols-12">
        <Panel className="span-7" title="What would an auditor flag today?"
               actions={<><Segmented label="Framework" value={framework} onChange={setFramework} options={[{ value: "ISO27001", label: "ISO 27001" }, { value: "CSF", label: "NIST CSF" }]} />
                 <button className="btn primary" disabled={simBusy} onClick={simulate}><Sparkles size={15} />{simBusy ? "Reviewing…" : "Run review"}</button></>}>
          {!sim ? <Empty title="Run a pre-audit review" body="Reads current control states, lapsed attestations and active exceptions, then lists likely findings with the controls they cite." /> : (
            <div className="stack" style={{ gap: 10 }}>
              {findings.map((f, i) => (
                <div key={i} className="glass" style={{ padding: "12px 14px", borderRadius: 12 }}>
                  <div className="row" style={{ alignItems: "flex-start" }}>
                    <StatePill state={SEV[f.severity] || "not_assessed"} label={f.severity[0].toUpperCase() + f.severity.slice(1)} />
                    <div style={{ flex: 1, fontSize: 13.5 }}>{f.finding}
                      {f.auditor_would_ask_for && <div className="faint" style={{ fontSize: 12.5, marginTop: 4 }}>They will ask for: {f.auditor_would_ask_for}</div>}
                      <div className="mono faint" style={{ marginTop: 4 }}>cites {f.citations.join(", ")}</div></div>
                  </div>
                </div>
              ))}
              {sim.rejected?.length > 0 && (
                <div className="faint" style={{ fontSize: 12.5 }}>
                  {sim.rejected.length} claim{sim.rejected.length > 1 ? "s were" : " was"} removed for citing evidence that does not exist: {sim.rejected.map((r) => `“${r.finding}”`).join("; ")}
                </div>
              )}
            </div>
          )}
        </Panel>

        <Panel className="span-5" title="Ask about your data" note="Read-only, over a point-in-time snapshot. The query is always shown.">
          <form onSubmit={(e) => { e.preventDefault(); ask(); }} className="row">
            <input className="input" aria-label="Question" placeholder="Ask a question in plain language" value={question} onChange={(e) => setQuestion(e.target.value)} />
            <button className="btn primary" disabled={askBusy}>{askBusy ? "…" : "Ask"}</button>
          </form>
          <div className="row" style={{ flexWrap: "wrap", gap: 6, margin: "12px 0" }}>
            {EXAMPLES.map((q) => <button key={q} className="chip" style={{ border: 0, cursor: "pointer" }} onClick={() => ask(q)}>{q}</button>)}
          </div>
          {answer && (answer.error ? <div style={{ color: "var(--state-failing)" }}>{answer.error}</div> : (
            <>
              <pre className="glass mono" style={{ padding: 12, borderRadius: 10, whiteSpace: "pre-wrap", marginBottom: 12 }}>{answer.sql}</pre>
              <Table rows={answer.rows} columns={answer.columns.map((c) => ({ key: c, label: c }))} />
            </>
          ))}
        </Panel>
      </div>
    </div>
  );
}
