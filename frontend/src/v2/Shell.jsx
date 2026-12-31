/**
 * rexdr - Frontend
 * v2/Shell.jsx - Application frame: navigation rail and top bar
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : The persistent frame around every page. The rail groups the
 *           product the way its users think - assurance first, operations
 *           second, platform last - and collapses to icons on narrow
 *           screens. On phones it becomes a drawer opened from the top
 *           bar, closed by navigating, Escape or the backdrop. The top bar
 *           carries the organisation, the demo-workspace notice when it
 *           applies, the theme switch and the signed-in person.
 * Updated : 2026-12-09 - A glass-effects switch beside the theme switch.
 * Updated : 2026-12-13 - Setup in the Platform group; administrator-only
 *           items are hidden from other roles.
 * Updated : 2026-12-14 - Hosted organisations do not see the provider's
 *           operations pages (the gateway refuses them anyway).
 *
 * --- Part of the REXDR platform. ---
 */

import { useEffect, useState } from "react";
import { NavLink, useLocation } from "react-router-dom";
import {
  LayoutGrid, ShieldCheck, Crosshair, Link2, Scale, History, ClipboardCheck, FileBadge, ScrollText,
  Siren, Radar, Satellite, Sparkles, Settings2, Moon, Sun, LogOut, Menu, X, Layers, Square, Cable,
} from "lucide-react";
import { useSession } from "./session";
import { assurance } from "../lib/api";
import { DEMO_ORG } from "../lib/demo";
import { Monogram } from "./Seal";

const NAV = [
  { group: "Assurance", items: [
    { to: "/", label: "Overview", icon: LayoutGrid, end: true },
    { to: "/controls", label: "Controls", icon: ShieldCheck },
    { to: "/coverage", label: "Detection coverage", icon: Crosshair, provider: true },
    { to: "/evidence", label: "Evidence vault", icon: Link2 },
    { to: "/risk", label: "Risk register", icon: Scale },
    { to: "/time-machine", label: "Time Machine", icon: History },
    { to: "/attestations", label: "Attestations", icon: ClipboardCheck },
    { to: "/governance", label: "Exceptions and policies", icon: ScrollText },
    { to: "/reports", label: "Reports and audits", icon: FileBadge },
  ]},
  { group: "Operations", items: [
    { to: "/response", label: "Response", icon: Siren, provider: true },
    { to: "/detections/windows_event", label: "Detections", icon: Radar, match: "/detections", provider: true },
    { to: "/sources", label: "Intelligence and cloud", icon: Satellite, provider: true },
  ]},
  { group: "Platform", items: [
    { to: "/assistant", label: "Assistant", icon: Sparkles, provider: true },
    { to: "/admin", label: "Administration", icon: Settings2, admin: true },
    { to: "/setup", label: "Setup", icon: Cable, admin: true, provider: true, match: "/setup" },
  ]},
];

export function Sidebar({ open = false, onClose = () => {} }) {
  const { pathname } = useLocation();
  const { can, hosted } = useSession();

  // The drawer closes whenever the route changes or Escape is pressed.
  useEffect(() => { onClose(); }, [pathname]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  return (
    <>
      <div className={`nav-scrim${open ? " open" : ""}`} onClick={onClose} aria-hidden="true" />
      <nav id="main-nav" className={`glass sidebar${open ? " open" : ""}`} aria-label="Main">
        <div className="row" style={{ padding: "18px 18px 14px", gap: 12 }}>
          <Monogram size={32} />
          <div className="rail-label">
            <div className="wordmark">REXDR</div>
            <div className="faint" style={{ fontSize: 11.5, marginTop: -2 }}>Control assurance</div>
          </div>
          <div className="spacer" />
          <button className="btn icon ghost only-mobile" onClick={onClose} aria-label="Close navigation"><X size={18} /></button>
        </div>
        <div style={{ flex: 1, overflowY: "auto", padding: "4px 10px 16px" }}>
          {NAV.map((section) => ({ ...section, items: section.items.filter((item) =>
            (!item.admin || can()) && !(item.provider && hosted)) })).filter((section) => section.items.length).map((section) => (
            <div key={section.group} style={{ marginTop: 14 }}>
              <div className="faint rail-label" style={{ fontSize: 11.5, padding: "0 10px 6px" }}>{section.group}</div>
              {section.items.map(({ to, label, icon: Icon, end, match }) => (
                <NavLink key={to} to={to} end={end} title={label}
                  className={({ isActive }) => `nav-item${isActive || (match && pathname.startsWith(match)) ? " active" : ""}`}>
                  <Icon size={17} strokeWidth={1.7} />
                  <span className="rail-label">{label}</span>
                </NavLink>
              ))}
            </div>
          ))}
        </div>
      </nav>
    </>
  );
}

export function TopBar({ onMenu = () => {}, menuOpen = false }) {
  const { user, theme, setTheme, reduced, setEffects, signOut, demo } = useSession();
  const initials = (user?.display_name || user?.username || "?").split(/[\s.]+/).map((p) => p[0]).join("").slice(0, 2).toUpperCase();
  const [organisation, setOrganisation] = useState("");
  const { pathname } = useLocation();
  const inSetup = pathname.startsWith("/setup");   // read again on leaving the wizard, which can change it
  useEffect(() => {
    if (demo || inSetup) return undefined;
    let alive = true;
    assurance.organisation().then((o) => alive && setOrganisation(o.name)).catch(() => {});
    return () => { alive = false; };
  }, [demo, inSetup, user?.tenant_id]);
  return (
    <header className="row topbar">
      <button className="btn icon ghost only-mobile" onClick={onMenu} aria-label="Open navigation"
              aria-expanded={menuOpen} aria-controls="main-nav"><Menu size={19} /></button>
      <div style={{ minWidth: 0 }}>
        <div className="truncate" style={{ fontWeight: 600 }}>{demo ? DEMO_ORG : organisation || "Your organisation"}</div>
        <div className="faint hide-mobile" style={{ fontSize: 12.5 }}>
          {demo ? "Demo workspace with sample data. Nothing here is a real record." : "Production workspace"}
        </div>
      </div>
      {demo && <span className="chip hide-mobile" style={{ background: "var(--accent-wash)", color: "var(--accent)" }}>Demo workspace</span>}
      <div className="spacer" />
      <button className="btn icon ghost" aria-pressed={reduced}
              aria-label={reduced ? "Turn glass effects back on" : "Reduce glass effects"}
              title={reduced ? "Glass effects off - solid panes" : "Reduce glass effects (solid panes, no blur)"}
              onClick={() => setEffects(reduced ? "full" : "reduced")}>
        {reduced ? <Square size={17} /> : <Layers size={17} />}
      </button>
      <button className="btn icon ghost" aria-label={theme === "obsidian" ? "Switch to light theme" : "Switch to dark theme"}
              title={theme === "obsidian" ? "Platinum (light)" : "Obsidian (dark)"}
              onClick={() => setTheme(theme === "obsidian" ? "platinum" : "obsidian")}>
        {theme === "obsidian" ? <Sun size={18} /> : <Moon size={18} />}
      </button>
      <div className="row" style={{ gap: 10 }}>
        <div aria-hidden="true" style={{ width: 34, height: 34, borderRadius: "50%", display: "grid", placeItems: "center",
             fontSize: 12.5, fontWeight: 600, background: "var(--accent-wash)", color: "var(--accent)",
             border: "1px solid var(--hairline-strong)" }}>{initials}</div>
        <div className="hide-mobile" style={{ lineHeight: 1.25 }}>
          <div style={{ fontWeight: 500, fontSize: 13.5 }}>{user?.display_name || user?.username}</div>
          <div className="faint" style={{ fontSize: 12 }}>{user?.role_label}</div>
        </div>
        <button className="btn icon ghost" onClick={signOut} aria-label="Sign out" title="Sign out"><LogOut size={17} /></button>
      </div>
    </header>
  );
}
