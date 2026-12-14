/**
 * rexdr - Frontend
 * v2/pages/Risk.jsx - The quantified risk register
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : Every open risk with its estimated annual loss as a range on a
 *           shared scale, so the biggest exposures stand out. Opening a
 *           risk shows the simulated loss distribution and every input
 *           behind it; GRC users can change the three-point estimates,
 *           treatment and owner, and the simulation re-runs on save.
 *
 * --- Part of the REXDR platform. ---
 */

import { useEffect, useState } from "react";
import { Plus } from "lucide-react";
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis } from "recharts";
import { assurance } from "../../lib/api";
import { useSession } from "../session";
import { Async, Drawer, KeyValue, Modal, PageHeader, Panel, RangeBar, SectionLabel, Table, Tag, money, since, useAsync, useToast } from "../ui";

const TREATMENTS = { mitigate: "Mitigate", accept: "Accept", transfer: "Transfer", avoid: "Avoid" };
const INPUTS = [["tef", "Threat events per year", 1], ["vuln", "Chance an event becomes a loss (0-1)", 0.01], ["lm", "Loss per event (USD)", 1000]];

function EstimateEditor({ value, onChange, disabled }) {
  return (
    <div className="stack" style={{ gap: 12 }}>
      {INPUTS.map(([key, label, step]) => (
        <div key={key}>
          <div className="faint" style={{ fontSize: 12.5, marginBottom: 6 }}>{label}</div>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 8 }}>
            {["Minimum", "Most likely", "Maximum"].map((name, i) => (
              <input key={name} className="input num" type="number" step={step} min={0} aria-label={`${label} ${name}`}
                     disabled={disabled} placeholder={name} value={value[key]?.[i] ?? ""}
                     onChange={(e) => { const next = [...(value[key] || [0, 0, 0])]; next[i] = Number(e.target.value); onChange({ ...value, [key]: next }); }} />
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}

function RiskDrawer({ riskId, onClose, onSaved }) {
  const result = useAsync(() => (riskId ? assurance.risk(riskId) : Promise.resolve(null)), [riskId]);
  const { can } = useSession();
  const toast = useToast();
  const [draft, setDraft] = useState(null);
  useEffect(() => {
    if (result.data) setDraft({ owner: result.data.owner || "", treatment: result.data.treatment, treatment_plan: result.data.treatment_plan || "",
                                tef: result.data.fair_inputs?.tef, vuln: result.data.fair_inputs?.vuln, lm: result.data.fair_inputs?.lm });
  }, [result.data]);

  async function save() {
    try { await assurance.updateRisk(riskId, draft); toast("Risk updated and re-simulated"); result.reload(); onSaved(); }
    catch (e) { toast(e.message, "error"); }
  }

  const r = result.data;
  return (
    <Drawer open={!!riskId} onClose={onClose} subtitle={r ? (r.source === "auto" ? `Opened automatically by ${r.source_ref}` : "Entered manually") : ""}
            title={r ? r.title.replace(" - control failure", "") : "Loading…"}
            actions={can("grc") && draft && <button className="btn primary" onClick={save}>Save and re-simulate</button>}>
      <Async result={result} rows={6}>
        {(r) => r && draft && (
          <>
            <p className="muted" style={{ fontSize: 14 }}>{r.description}</p>
            <SectionLabel>Estimated annual loss</SectionLabel>
            <RangeBar p10={r.fair_results.p10} p50={r.fair_results.p50} p90={r.fair_results.p90} max={r.fair_results.p95} />
            <div style={{ height: 150, marginTop: 14 }}>
              <ResponsiveContainer>
                <BarChart data={r.fair_results.histogram} margin={{ top: 4, right: 0, left: 0, bottom: 0 }}>
                  <XAxis dataKey="to" tick={{ fill: "var(--ink-3)", fontSize: 10.5 }} tickLine={false} axisLine={false}
                         tickFormatter={(v) => money(v)} minTickGap={40} />
                  <Tooltip cursor={{ fill: "var(--neutral-wash)" }} formatter={(v) => [`${v.toLocaleString()} of ${r.fair_results.iterations.toLocaleString()} simulated years`, ""]}
                           labelFormatter={(v) => `up to ${money(v)}`}
                           contentStyle={{ background: "var(--glass-solid)", border: "1px solid var(--hairline-strong)", borderRadius: 10, fontSize: 12 }} />
                  <Bar dataKey="count" fill="var(--steel)" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
            <div className="faint" style={{ fontSize: 12.5 }}>
              {Math.round(r.fair_results.prob_any_loss * 100)}% of simulated years see any loss. Seeded, so the same inputs always reproduce these figures.
            </div>

            <SectionLabel>Inputs {r.fair_inputs?.customised ? "" : "(template defaults until edited)"}</SectionLabel>
            <EstimateEditor value={draft} onChange={setDraft} disabled={!can("grc")} />

            <SectionLabel>Treatment</SectionLabel>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
              <div className="field"><label htmlFor="tr">Decision</label>
                <select id="tr" className="select" disabled={!can("grc")} value={draft.treatment} onChange={(e) => setDraft({ ...draft, treatment: e.target.value })}>
                  {Object.entries(TREATMENTS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                </select></div>
              <div className="field"><label htmlFor="ow">Risk owner</label>
                <input id="ow" className="input" disabled={!can("grc")} value={draft.owner} onChange={(e) => setDraft({ ...draft, owner: e.target.value })} /></div>
            </div>
            <div className="field" style={{ marginTop: 10 }}><label htmlFor="tp">Plan</label>
              <textarea id="tp" className="textarea" disabled={!can("grc")} value={draft.treatment_plan} onChange={(e) => setDraft({ ...draft, treatment_plan: e.target.value })} /></div>

            <SectionLabel>Linked controls</SectionLabel>
            <div className="row" style={{ flexWrap: "wrap", gap: 6 }}>{r.controls.map((c) => <Tag key={c}>{c}</Tag>)}</div>
          </>
        )}
      </Async>
    </Drawer>
  );
}

export default function Risk() {
  const result = useAsync(() => assurance.risks(), []);
  const { can } = useSession();
  const toast = useToast();
  const [selected, setSelected] = useState(null);
  const [creating, setCreating] = useState(false);
  const [form, setForm] = useState({ title: "", description: "", owner: "", treatment: "mitigate", tef: [1, 2, 6], vuln: [0.1, 0.25, 0.5], lm: [25000, 150000, 1000000] });

  async function create() {
    try { await assurance.createRisk(form); toast("Risk added and simulated"); setCreating(false); result.reload(); }
    catch (e) { toast(e.message, "error"); }
  }

  return (
    <div className="page-inner">
      <PageHeader title="Risk register"
        lede="Control failures open a risk automatically and a recovery closes it. Loss is a range from a seeded Monte Carlo simulation; every input is visible and editable."
        actions={can("grc") && <button className="btn primary" onClick={() => setCreating(true)}><Plus size={16} />Add a risk</button>} />
      <Panel pad={false}>
        <div style={{ padding: "16px 22px" }}>
          <Async result={result} rows={8}>
            {(d) => {
              const rows = [...d.risks].filter((r) => r.status !== "closed").sort((a, b) => b.fair_results.p50 - a.fair_results.p50);
              const max = Math.max(...rows.map((r) => r.fair_results.p90), 1);
              return (
                <Table rows={rows} rowKey={(r) => r.risk_id} onRowClick={(r) => setSelected(r.risk_id)} columns={[
                  { key: "t", label: "Risk", render: (r) => (
                    <div><div style={{ fontWeight: 500 }}>{r.title.replace(" - control failure", "")}</div>
                      <div className="faint" style={{ fontSize: 12.5 }}>{r.source === "auto" ? `From failing test ${r.source_ref}` : "Entered manually"} · updated {since(r.updated_at)}</div></div>) },
                  { key: "range", label: "Annual loss, likely range", width: 300, render: (r) => (
                    <RangeBar p10={r.fair_results.p10} p50={r.fair_results.p50} p90={r.fair_results.p90} max={max} currency={d.currency} />) },
                  { key: "tr", label: "Treatment", width: 120, render: (r) => <Tag>{TREATMENTS[r.treatment]}</Tag> },
                  { key: "own", label: "Owner", width: 150, render: (r) => r.owner || <span style={{ color: "var(--state-atrisk)" }}>Unassigned</span> },
                ]} />
              );
            }}
          </Async>
        </div>
      </Panel>

      <RiskDrawer riskId={selected} onClose={() => setSelected(null)} onSaved={result.reload} />

      <Modal open={creating} onClose={() => setCreating(false)} title="Add a risk"
             footer={<><button className="btn" onClick={() => setCreating(false)}>Cancel</button>
                      <button className="btn primary" disabled={form.title.length < 3} onClick={create}>Add and simulate</button></>}>
        <div className="stack" style={{ gap: 12 }}>
          <div className="field"><label htmlFor="rt">Title</label><input id="rt" className="input" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} /></div>
          <div className="field"><label htmlFor="rd">Scenario</label><textarea id="rd" className="textarea" value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></div>
          <EstimateEditor value={form} onChange={setForm} />
        </div>
      </Modal>
    </div>
  );
}
