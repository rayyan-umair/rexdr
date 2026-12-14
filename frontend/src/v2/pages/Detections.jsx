/**
 * rexdr - Frontend
 * v2/pages/Detections.jsx - Detection engines
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : Wraps the v1 engine views - detections, live telemetry,
 *           investigation blade - under one heading with an engine switcher.
 *           The v1 views inherit the v2 themes through the design tokens,
 *           so detection work and assurance work look like one product.
 *
 * --- Part of the REXDR platform. ---
 */

import { NavLink, useParams } from "react-router-dom";
import EngineView from "../../pages/EngineView";
import { ENGINES } from "../../design/tokens";
import { PageHeader } from "../ui";

const ORDER = ["windows_event", "network_flow", "dns", "identity", "siem", "asset_discovery", "vulnerability", "response"];

export default function Detections() {
  const { engineId } = useParams();
  return (
    <div className="page-inner">
      <PageHeader title="Detections"
        lede="Every detection here is also evidence: each maps to controls, and counts toward coverage only once its validation test has shown it fires." />
      <nav className="row" aria-label="Detection engines" style={{ gap: 6, flexWrap: "wrap", marginBottom: 16 }}>
        {ORDER.map((id) => (
          <NavLink key={id} to={`/detections/${id}`} className={({ isActive }) => `btn sm ${isActive ? "" : "ghost"}`}
                   style={({ isActive }) => (isActive ? { borderColor: "var(--accent)", color: "var(--ink)" } : undefined)}>
            {ENGINES[id]?.label}
          </NavLink>
        ))}
      </nav>
      <div className="glass" style={{ padding: 4, borderRadius: 14, overflow: "hidden" }}>
        <EngineView key={engineId} />
      </div>
    </div>
  );
}
