/**
 * rexdr - Frontend
 * v2/pages/Overview.jsx - Assurance overview
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : The first screen a CISO sees. It opens with a sentence, not a
 *           widget: readiness, what is failing, and what the worst gap
 *           costs - set beside the assurance seal, whose foil ring fills to
 *           the score. Beneath it, the control mosaic shows the whole framework
 *           at once; around it sit the money at stake, decisions waiting on
 *           people, the integrity of the evidence chain and the trend.
 * Updated : 2026-12-14 - Hosted organisations do not see the provider's
 *           pending containment decisions.
 * Updated : 2026-12-13 - Administrators see a prompt to finish setup until
 *           every required step has been applied.
 *
 * --- Part of the REXDR platform. ---
 */

import { useState } from "react";
import { Link } from "react-router-dom";
import { Area, AreaChart, ResponsiveContainer, Tooltip, XAxis, YAxis, CartesianGrid } from "recharts";
import { Cable } from "lucide-react";
import { approvals, assurance, setup, vault } from "../../lib/api";
import { useSession } from "../session";
import ControlDrawer from "../ControlDrawer";
import Mosaic, { Legend } from "../Mosaic";
import { Seal } from "../Seal";
import { Async, Panel, RangeBar, Segmented, StatePill, actionLabel, money, since, useAsync } from "../ui";

const FRAMEWORK_NAMES = { ISO27001: "ISO 27001", CSF: "NIST CSF 2.0" };

/** Shown to the provider's administrators until every required setup step is applied. */
function SetupPrompt() {
  const { can } = useSession();
  const status = useAsync(() => (can() ? setup.state().catch(() => null) : Promise.resolve(null)), []);
  const s = status.data;
  if (!s || s.completed) return null;
  const left = s.sections.filter((x) => !x.optional && x.kind !== "review" && !["tested", "complete"].includes(s.status[x.id])).length;
  return (
    <div className="glass setup-banner">
      <Cable size={18} />
      <div style={{ flex: 1 }}>
        <div style={{ fontWeight: 600 }}>{s.applied_at ? "Setup has unapplied changes" : "Finish connecting REXDR to this organisation"}</div>
        <div className="muted" style={{ fontSize: 13.5 }}>
          {left ? `${left} required step${left > 1 ? "s" : ""} left. Until then, figures on this page cover only what is connected.` : "Every required step is ready to apply."}
        </div>
      </div>
      <Link className="btn primary" to="/setup">Open setup</Link>
    </div>
  );
}

export default function Overview() {
  const [framework, setFramework] = useState("ISO27001");
  const [selected, setSelected] = useState(null);
  const posture = useAsync(() => assurance.posture(), []);
  const controls = useAsync(() => assurance.controls(framework), [framework]);
  const trend = useAsync(() => assurance.trend(framework, 90), [framework]);
  const chain = useAsync(() => Promise.all([vault.stats(), vault.verify()]), []);
  const { hosted } = useSession();
  const pending = useAsync(() => (hosted ? Promise.resolve({ approvals: [] }) : approvals.list("pending")), [hosted]);

  return (
    <div className="page-inner">
      <SetupPrompt />
      <Async result={posture} rows={3}>
        {(p) => {
          const fw = p.frameworks.find((f) => f.framework === framework) || p.frameworks[0];
          const worst = p.top_risks[0];
          const failing = fw?.counts.failing ?? 0;
          return (
            <section className="hero">
              <div>
                <h1 className="hero-title">
                  {FRAMEWORK_NAMES[framework]} readiness is <span className="num">{fw?.score}%</span>.
                </h1>
                <p className="hero-lede">
                  {failing === 0 ? "No control is failing its tests." :
                    `${failing} control${failing === 1 ? " is" : "s are"} failing ${failing === 1 ? "its" : "their"} tests.`}{" "}
                  {worst && <>The costliest open gap, <Link to="/risk">
                    {worst.title.replace(" - control failure", "").replace(/^./, (m) => m.toLowerCase())}</Link>, carries an estimated{" "}
                    <span className="num" style={{ color: "var(--ink)" }}>{money(worst.fair_results.p10)}–{money(worst.fair_results.p90)}</span> a year.</>}
                  {" "}{fw?.automated_share_pct}% of controls are tested automatically.
                </p>
                <div className="hero-meta">
                  <Segmented label="Framework" value={framework} onChange={setFramework}
                             options={p.frameworks.map((f) => ({ value: f.framework, label: FRAMEWORK_NAMES[f.framework] || f.framework }))} />
                  <Link className="btn" to="/reports">Prepare the audit pack</Link>
                </div>
              </div>
              <Seal key={framework} score={fw?.score ?? 0} size={330}
                    caption={`${fw?.counts.passing ?? 0} of ${(fw?.controls_total ?? 0) - (fw?.counts.not_applicable ?? 0)} controls passing`}
                    microtext={`${FRAMEWORK_NAMES[framework] || framework} assurance seal · evidence chain verified · REXDR`} />
            </section>
          );
        }}
      </Async>

      <div className="grid cols-12">
        <Panel className="span-8" title="Every control, live"
               note="Each tile is one control. Select a tile to see its tests and sealed evidence."
               actions={<Link className="btn sm" to="/controls">Open controls</Link>}>
          <Async result={controls} rows={8}>
            {(c) => (
              <>
                <div style={{ marginBottom: 14 }}><Legend counts={c.counts} /></div>
                <Mosaic controls={c.controls} onSelect={(x) => setSelected(x.uid)} />
              </>
            )}
          </Async>
        </Panel>

        <div className="span-4 stack" style={{ gap: 18 }}>
          <Panel title="Estimated annual loss from open gaps" note="Monte Carlo range across the open risk register">
            <Async result={posture} rows={2}>
              {(p) => (
                <>
                  <div className="serif num" style={{ fontSize: 40, lineHeight: 1 }}>{money(p.exposure.p50)}</div>
                  <div className="faint" style={{ fontSize: 12.5, margin: "4px 0 14px" }}>in a typical year, {money(p.exposure.p90)} in a bad one (1 in 10)</div>
                  <RangeBar p10={p.exposure.p10} p50={p.exposure.p50} p90={p.exposure.p90} max={p.exposure.p90 * 1.05} />
                  <div className="stack" style={{ gap: 8, marginTop: 16 }}>
                    {p.top_risks.slice(0, 3).map((r) => (
                      <Link key={r.risk_id} to="/risk" className="row" style={{ justifyContent: "space-between", fontSize: 13 }}>
                        <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{r.title.replace(" - control failure", "")}</span>
                        <span className="num muted">{money(r.fair_results.p50)}</span>
                      </Link>
                    ))}
                  </div>
                </>
              )}
            </Async>
          </Panel>

          {!hosted && (
          <Panel title="Waiting on a decision" actions={<Link className="btn sm" to="/response">Review</Link>}>
            <Async result={pending} rows={2}>
              {(a) => a.approvals?.length ? (
                <div className="stack" style={{ gap: 10 }}>
                  {a.approvals.slice(0, 3).map((x) => (
                    <div key={x.approval_id} className="row" style={{ alignItems: "flex-start" }}>
                      <StatePill state="at_risk" label="Pending" />
                      <div style={{ fontSize: 13.5 }}>
                        {actionLabel(x.action_type)} for <strong>{x.entity_id}</strong>
                        <div className="faint" style={{ fontSize: 12 }}>requested {since(x.requested_at)} · expires {since(x.expires_at)}</div>
                      </div>
                    </div>
                  ))}
                </div>
              ) : <div className="muted">No containment is waiting for approval.</div>}
            </Async>
          </Panel>
          )}

          <Panel title="Evidence chain" actions={<Link className="btn sm" to="/evidence">Inspect</Link>}>
            <Async result={chain} rows={2}>
              {([stats, v]) => (
                <div className="row" style={{ alignItems: "flex-start", gap: 14 }}>
                  <svg width="42" height="42" viewBox="0 0 42 42" aria-hidden="true">
                    <circle cx="21" cy="21" r="19" fill="none" stroke={v.intact ? "var(--state-passing)" : "var(--state-failing)"} strokeWidth="1.5" />
                    <path d={v.intact ? "M13 21.5l5.5 5.5L29.5 15" : "M15 15l12 12M27 15L15 27"} fill="none"
                          stroke={v.intact ? "var(--state-passing)" : "var(--state-failing)"} strokeWidth="2" strokeLinecap="round" />
                  </svg>
                  <div style={{ fontSize: 13.5 }}>
                    <div style={{ fontWeight: 600 }}>{v.intact ? "Intact and verified" : "Verification failed"}</div>
                    <div className="muted"><span className="num">{stats.chain_length.toLocaleString()}</span> records,{" "}
                      <span className="num">{v.checkpoints_checked}</span> signed checkpoints</div>
                    <div className="faint" style={{ fontSize: 12 }}>last checkpoint {since(stats.last_checkpoint?.created_at)}</div>
                  </div>
                </div>
              )}
            </Async>
          </Panel>
        </div>

        <Panel className="span-8" title="Readiness over 90 days" note="Daily snapshot of the framework score">
          <Async result={trend} rows={4}>
            {(t) => (
              <div style={{ height: 220 }}>
                <ResponsiveContainer>
                  <AreaChart data={t.points} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                    <defs>
                      <linearGradient id="trendFill" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="var(--accent)" stopOpacity={0.28} />
                        <stop offset="100%" stopColor="var(--accent)" stopOpacity={0} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid stroke="var(--chart-grid)" vertical={false} />
                    <XAxis dataKey="snapshot_date" tick={{ fill: "var(--ink-3)", fontSize: 11 }} tickLine={false} axisLine={false}
                           minTickGap={48} tickFormatter={(d) => new Date(d).toLocaleDateString(undefined, { month: "short", day: "numeric" })} />
                    <YAxis domain={["dataMin - 4", 100]} tick={{ fill: "var(--ink-3)", fontSize: 11 }} tickLine={false} axisLine={false}
                           tickFormatter={(v) => `${Math.round(v)}%`} />
                    <Tooltip contentStyle={{ background: "var(--glass-solid)", border: "1px solid var(--hairline-strong)", borderRadius: 10, fontSize: 12.5 }}
                             labelStyle={{ color: "var(--ink-2)" }} formatter={(v) => [`${v}%`, "Readiness"]} />
                    <Area type="monotone" dataKey="score" stroke="var(--accent)" strokeWidth={2} fill="url(#trendFill)" />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            )}
          </Async>
        </Panel>

        <Panel className="span-4" title="Failing now">
          <Async result={posture} rows={4}>
            {(p) => { const failing = (p.failing_controls ?? []).filter((c) => c.framework === framework); return failing.length ? (
              <div className="stack" style={{ gap: 2 }}>
                {failing.map((c) => (
                  <button key={c.uid} className="btn ghost" onClick={() => setSelected(c.uid)}
                          style={{ height: "auto", padding: "8px 10px", justifyContent: "flex-start", textAlign: "left", flexDirection: "column", alignItems: "flex-start", gap: 2, whiteSpace: "normal", width: "100%" }}>
                    <span style={{ color: "var(--ink)" }}><strong>{c.ref}</strong> {c.title}</span>
                    <span className="faint" style={{ fontSize: 12, fontWeight: 400 }}>{c.reason?.replace("Failing: ", "")}</span>
                  </button>
                ))}
              </div>
            ) : <div className="muted">Nothing is failing.</div>; }}
          </Async>
        </Panel>
      </div>

      <ControlDrawer uid={selected} onClose={() => setSelected(null)} onOpenControl={setSelected} />
    </div>
  );
}
