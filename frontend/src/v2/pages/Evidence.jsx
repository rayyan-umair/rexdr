/**
 * rexdr - Frontend
 * v2/pages/Evidence.jsx - The evidence vault
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : Shows the hash chain the way an auditor would test it: verify
 *           the whole chain on demand, see each record's link to the one
 *           before, inspect the signed checkpoints and the public key that
 *           proves them, and filter records by kind.
 *
 * --- Part of the REXDR platform. ---
 */

import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { vault } from "../../lib/api";
import { useSession } from "../session";
import { Async, Drawer, KeyValue, PageHeader, Panel, Segmented, Table, shortHash, since, stamp, useAsync, useToast } from "../ui";

const KINDS = ["", "control_test", "validation_run", "attestation", "approval", "case_file", "platform_audit", "risk_change"];

export default function Evidence() {
  const [kind, setKind] = useState("");
  const [selected, setSelected] = useState(null);
  const [verifying, setVerifying] = useState(false);
  const stats = useAsync(() => vault.stats(), []);
  const verify = useAsync(() => vault.verify(), []);
  const records = useAsync(() => vault.evidence({ kind, limit: 60 }), [kind]);
  const checkpoints = useAsync(() => vault.checkpoints(), []);
  const { can } = useSession();
  const toast = useToast();

  async function reverify() {
    setVerifying(true);
    await verify.reload();
    setTimeout(() => setVerifying(false), 600);
  }

  async function checkpoint() {
    try { const cp = await vault.checkpoint(); toast(`Checkpoint signed at record ${cp.seq}`); checkpoints.reload(); }
    catch (e) { toast(e.message, "error"); }
  }

  return (
    <div className="page-inner">
      <PageHeader title="Evidence vault"
        lede="Every result, decision and action is appended to one hash chain and the chain head is signed on a schedule. Editing, removing or reordering any record breaks every link after it."
        actions={<>
          {can("grc", "responder") && <button className="btn" onClick={checkpoint}>Sign a checkpoint now</button>}
          <button className="btn primary" onClick={reverify} disabled={verifying}><ShieldCheck size={16} />{verifying ? "Verifying…" : "Verify the whole chain"}</button>
        </>} />

      <div className="grid cols-12">
        <Panel className="span-5" title="Integrity">
          <Async result={verify} rows={4}>
            {(v) => (
              <>
                <div className="row" style={{ gap: 16, marginBottom: 18 }}>
                  <div style={{ width: 56, height: 56, borderRadius: "50%", display: "grid", placeItems: "center",
                                background: v.intact ? "var(--state-passing-wash)" : "var(--state-failing-wash)",
                                color: v.intact ? "var(--state-passing)" : "var(--state-failing)" }}>
                    <ShieldCheck size={26} />
                  </div>
                  <div>
                    <div className="serif" style={{ fontSize: 28, lineHeight: 1.1 }}>{v.intact ? "Chain intact" : "Chain broken"}</div>
                    <div className="faint" style={{ fontSize: 12.5 }}>verified {stamp(v.verified_at)}</div>
                  </div>
                </div>
                <KeyValue items={[
                  ["Records verified", <span className="num">{v.checked?.toLocaleString()}</span>],
                  ["Signed checkpoints", <span className="num">{v.checkpoints_checked} verified, {v.checkpoints_failed?.length || 0} failed</span>],
                  ["Signing key", <span className="mono">{v.key_id}</span>],
                  ["Chain head", <span className="mono">{shortHash(v.head_hash, 16)}</span>],
                  !v.intact && ["First break", <span style={{ color: "var(--state-failing)" }}>record {v.broken_seq}: {v.problem}</span>],
                ]} />
              </>
            )}
          </Async>
        </Panel>

        <Panel className="span-7" title="What the vault holds">
          <Async result={stats} rows={4}>
            {(s) => {
              const max = Math.max(...s.by_kind.map((k) => k.count));
              return (
                <div className="stack" style={{ gap: 9 }}>
                  {s.by_kind.map((k) => (
                    <div key={k.kind} className="row" style={{ gap: 12 }}>
                      <span style={{ width: 130, fontSize: 13 }} className="muted">{k.kind.replace("_", " ")}</span>
                      <div style={{ flex: 1, height: 8, borderRadius: 8, background: "var(--neutral-wash)" }}>
                        <div style={{ width: `${(100 * k.count) / max}%`, height: "100%", borderRadius: 8, background: "color-mix(in srgb, var(--steel) 70%, transparent)" }} />
                      </div>
                      <span className="num" style={{ width: 70, textAlign: "right", fontSize: 13 }}>{k.count.toLocaleString()}</span>
                    </div>
                  ))}
                </div>
              );
            }}
          </Async>
        </Panel>

        <Panel className="span-12" title="Records" pad={false}
          actions={<Segmented label="Record kind" value={kind} onChange={setKind}
            options={KINDS.slice(0, 6).map((k) => ({ value: k, label: k ? k.replace("_", " ").replace(/^./, (m) => m.toUpperCase()) : "All" }))} />}>
          <div style={{ padding: "8px 22px 16px" }}>
            <Async result={records} rows={8}>
              {(r) => (
                <Table rows={r.evidence} rowKey={(e) => e.evidence_id} onRowClick={setSelected} columns={[
                  { key: "seq", label: "Seq", width: 80, render: (e) => <span className="num">{e.seq}</span> },
                  { key: "kind", label: "Record", render: (e) => <div><div>{e.kind.replace("_", " ")}</div><div className="faint" style={{ fontSize: 12 }}>{e.subject}</div></div> },
                  { key: "src", label: "Written by", width: 130, render: (e) => <span className="muted">{e.actor}</span> },
                  { key: "prev", label: "Links to", width: 190, render: (e) => <span className="mono faint">{shortHash(e.prev_hash)}</span> },
                  { key: "hash", label: "Record hash", width: 190, render: (e) => <span className="mono">{shortHash(e.record_hash)}</span> },
                  { key: "t", label: "Recorded", width: 140, render: (e) => <span className="faint">{since(e.recorded_at)}</span> },
                ]} />
              )}
            </Async>
          </div>
        </Panel>

        <Panel className="span-12" title="Signed checkpoints" note="Ed25519 signatures over the chain head. Each is also written outside the vault as an anchor.">
          <Async result={checkpoints} rows={4}>
            {(c) => (
              <Table rows={c.checkpoints} rowKey={(x) => x.checkpoint_id} columns={[
                { key: "seq", label: "Covers records up to", render: (x) => <span className="num">{x.seq}</span> },
                { key: "h", label: "Chain head", render: (x) => <span className="mono">{shortHash(x.record_hash, 14)}</span> },
                { key: "sig", label: "Signature", render: (x) => <span className="mono faint">{shortHash(x.signature, 14)}</span> },
                { key: "r", label: "Reason", render: (x) => <span className="muted">{x.reason}</span> },
                { key: "t", label: "Signed", render: (x) => <span className="faint">{stamp(x.created_at)}</span> },
              ]} />
            )}
          </Async>
        </Panel>
      </div>

      <Drawer open={!!selected} onClose={() => setSelected(null)} subtitle={selected && `Record ${selected.seq}`}
              title={selected ? `${selected.kind.replace("_", " ")} · ${selected.subject}` : ""}>
        {selected && (
          <>
            <KeyValue items={[
              ["Evidence id", <span className="mono">{selected.evidence_id}</span>],
              ["Written by", selected.actor], ["Observed", stamp(selected.observed_at)], ["Recorded", stamp(selected.recorded_at)],
              ["Controls", selected.control_ids.join(", ") || "—"],
              ["Payload hash", <span className="mono">{selected.payload_hash}</span>],
              ["Previous hash", <span className="mono">{selected.prev_hash}</span>],
              ["Record hash", <span className="mono">{selected.record_hash}</span>],
            ]} />
            <h3 style={{ fontSize: 13, fontWeight: 600, color: "var(--ink-2)", margin: "22px 0 10px" }}>Payload</h3>
            <pre className="glass mono" style={{ padding: 14, borderRadius: 12, whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
              {JSON.stringify(selected.payload, null, 2)}
            </pre>
          </>
        )}
      </Drawer>
    </div>
  );
}
