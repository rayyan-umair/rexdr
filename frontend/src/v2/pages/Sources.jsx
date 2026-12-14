/**
 * rexdr - Frontend
 * v2/pages/Sources.jsx - Threat intelligence and cloud sources
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : The inputs beyond the on-premises engines: threat intelligence
 *           feeds and their indicators (with a manual retro-hunt across
 *           archived telemetry), and the cloud and identity sources with
 *           the posture facts their control tests depend on.
 *
 * --- Part of the REXDR platform. ---
 */

import { useState } from "react";
import { Search } from "lucide-react";
import { cloud, intel } from "../../lib/api";
import { useSession } from "../session";
import { Async, PageHeader, Panel, StatePill, Table, Tag, since, useAsync, useToast } from "../ui";

const SOURCE_NAMES = { entra_id: "Microsoft Entra ID", aws_cloudtrail: "AWS CloudTrail", suricata: "Suricata", zeek_conn: "Zeek", kubernetes: "Kubernetes audit" };

export default function Sources() {
  const feeds = useAsync(() => intel.feeds(), []);
  const [q, setQ] = useState("");
  const indicators = useAsync(() => intel.indicators(q), [q]);
  const sources = useAsync(() => cloud.sources(), []);
  const posture = useAsync(() => cloud.posture(), []);
  const { can } = useSession();
  const toast = useToast();
  const [hunting, setHunting] = useState(false);

  async function hunt() {
    setHunting(true);
    try { const r = await intel.hunt(); toast(`Retro-hunt finished: ${r.matches ?? 0} new match(es) across ${r.indicators ?? "all"} indicators`); }
    catch (e) { toast(e.message, "error"); } finally { setHunting(false); }
  }

  return (
    <div className="page-inner">
      <PageHeader title="Intelligence and cloud"
        lede="When a feed publishes a new indicator, REXDR searches the archived history for it, so a domain listed today is found in last month's DNS."
        actions={can("analyst", "responder") && <button className="btn primary" disabled={hunting} onClick={hunt}>{hunting ? "Hunting…" : "Hunt history now"}</button>} />

      <div className="grid cols-12">
        <Panel className="span-5" title="Intelligence feeds">
          <Async result={feeds} rows={4}>
            {(d) => (
              <Table rows={d.feeds} rowKey={(f) => f.name} columns={[
                { key: "n", label: "Feed", render: (f) => <div><div style={{ fontWeight: 500 }}>{f.name}</div>{f.last_error && <div style={{ color: "var(--state-failing)", fontSize: 12 }}>{f.last_error}</div>}</div> },
                { key: "i", label: "Indicators", align: "right", render: (f) => <span className="num">{(f.indicators || 0).toLocaleString()}</span> },
                { key: "u", label: "Updated", render: (f) => <StatePill state={f.last_error ? "failing" : "passing"} label={f.last_success ? since(f.last_success) : "never"} /> },
              ]} />
            )}
          </Async>
        </Panel>

        <Panel className="span-7" title="Indicators"
               actions={<div style={{ position: "relative", width: 240 }}>
                 <Search size={15} style={{ position: "absolute", left: 11, top: 11, color: "var(--ink-3)" }} />
                 <input className="input" placeholder="Search indicators" aria-label="Search indicators" value={q} onChange={(e) => setQ(e.target.value)} style={{ paddingLeft: 34 }} /></div>}>
          <Async result={indicators} rows={5}>
            {(d) => (
              <>
                <div className="faint" style={{ fontSize: 12.5, marginBottom: 8 }}>{d.total?.toLocaleString()} active indicators</div>
                <Table rows={d.indicators} rowKey={(i) => `${i.value}${i.source}`} columns={[
                  { key: "v", label: "Value", render: (i) => <span className="mono">{i.value}</span> },
                  { key: "t", label: "Type", width: 80, render: (i) => <Tag>{i.type}</Tag> },
                  { key: "s", label: "Source", render: (i) => <span className="muted">{i.source}</span> },
                  { key: "c", label: "Confidence", width: 100, align: "right", render: (i) => <span className="num">{i.confidence}</span> },
                ]} />
              </>
            )}
          </Async>
        </Panel>

        <Panel className="span-7" title="Cloud and identity sources" note="Each source is optional; an unconfigured one makes its control tests report no data, never a pass.">
          <Async result={sources} rows={5}>
            {(d) => (
              <Table rows={d.sources} rowKey={(s) => s.source} columns={[
                { key: "n", label: "Source", render: (s) => <span style={{ fontWeight: 500 }}>{SOURCE_NAMES[s.source] || s.source}</span> },
                { key: "c", label: "State", width: 170, render: (s) => !s.configured ? <StatePill state="not_assessed" label="Not configured" />
                  : s.last_error ? <StatePill state="failing" label="Failing" /> : <StatePill state="passing" label={`Collected ${since(s.last_success)}`} /> },
                { key: "r", label: "Records", align: "right", width: 110, render: (s) => <span className="num">{(s.records || 0).toLocaleString()}</span> },
              ]} />
            )}
          </Async>
        </Panel>

        <Panel className="span-5" title="Cloud posture facts" note="What the cloud control tests read">
          <Async result={posture} rows={3}>
            {(p) => (
              <div className="stack" style={{ gap: 14 }}>
                {[["MFA registered across Entra ID", p.entra_mfa_registered_pct != null ? `${p.entra_mfa_registered_pct}%` : "—", p.entra_mfa_registered_pct >= 98],
                  ["CloudTrail logging in every region", p.cloudtrail_multi_region_logging == null ? "—" : p.cloudtrail_multi_region_logging ? "Yes" : "No", p.cloudtrail_multi_region_logging],
                  ["Kubernetes audit events arriving", p.k8s_audit_receiving == null ? "—" : p.k8s_audit_receiving ? "Yes" : "No", p.k8s_audit_receiving]].map(([label, value, ok]) => (
                  <div key={label} className="row" style={{ justifyContent: "space-between" }}>
                    <span className="muted">{label}</span>
                    <span className="row" style={{ gap: 8 }}><span className="num" style={{ fontWeight: 600 }}>{value}</span>
                      <StatePill state={value === "—" ? "not_assessed" : ok ? "passing" : "at_risk"} label={value === "—" ? "No data" : ok ? "Meets test" : "Below threshold"} /></span>
                  </div>
                ))}
              </div>
            )}
          </Async>
        </Panel>
      </div>
    </div>
  );
}
