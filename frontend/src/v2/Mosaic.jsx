/**
 * rexdr - Frontend
 * v2/Mosaic.jsx - The control mosaic
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : Every control in a framework as one tile, coloured by its live
 *           state and grouped by domain - the whole posture readable at a
 *           glance, with any single control one click away. Tiles resolve
 *           in a diagonal wave on first render (the product's one
 *           orchestrated motion); reduced-motion users see them at once.
 *
 * --- Part of the REXDR platform. ---
 */

import { useMemo } from "react";
import { STATES } from "../design/tokens";

export function Legend({ counts }) {
  const order = ["passing", "excepted", "at_risk", "failing", "not_assessed"];
  return (
    <div className="row" style={{ flexWrap: "wrap", gap: 16, fontSize: 12.5 }}>
      {order.map((s) => (
        <span key={s} className="row" style={{ gap: 7 }}>
          <span className={`tile ${s}`} style={{ width: 11, height: 11, borderRadius: 3, cursor: "default", animation: "none" }} />
          <span className="muted">{STATES[s].label}</span>
          {counts && <span className="num" style={{ fontWeight: 600 }}>{counts[s] ?? 0}</span>}
        </span>
      ))}
    </div>
  );
}

export default function Mosaic({ controls, onSelect, compact = false }) {
  const groups = useMemo(() => {
    const map = new Map();
    for (const c of controls) {
      const key = c.group || "Other";
      if (!map.has(key)) map.set(key, { key, title: c.group_title || key, items: [] });
      map.get(key).items.push(c);
    }
    return [...map.values()];
  }, [controls]);

  let index = 0;
  return (
    <div role="list" aria-label="Controls by state">
      {groups.map((g, gi) => (
        <div key={g.key} className="mosaic-group" style={compact ? { gridTemplateColumns: "120px 1fr" } : undefined}>
          <div style={{ paddingTop: 2 }}>
            <div style={{ fontSize: 12.5, fontWeight: 600 }}>{g.key}</div>
            <div className="faint" style={{ fontSize: 11.5, lineHeight: 1.3 }}>{g.title}</div>
          </div>
          <div className="mosaic-tiles">
            {g.items.map((c) => {
              const i = index++;
              return (
                <button key={c.uid} role="listitem" className={`tile ${c.state}`}
                        style={{ animationDelay: `${Math.min(900, (i % 18) * 22 + gi * 45)}ms` }}
                        title={`${c.ref} - ${c.title}\n${STATES[c.state]?.label}${c.reason ? ` - ${c.reason}` : ""}`}
                        aria-label={`${c.ref} ${c.title}: ${STATES[c.state]?.label}`}
                        onClick={() => onSelect?.(c)} />
              );
            })}
          </div>
        </div>
      ))}
    </div>
  );
}
