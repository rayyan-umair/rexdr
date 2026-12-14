/**
 * rexdr - Frontend
 * v2/ui.jsx - Shared interface components for REXDR v2
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : The small set of components every v2 page is assembled from:
 *           page headers, glass panels, state and severity pills, the loss
 *           range bar, data tables, drawers, modals, toasts, empty states
 *           and the async data hook. Pages compose these and never restyle
 *           them, which is what keeps fourteen screens reading as one
 *           product.
 *
 * --- Part of the REXDR platform. ---
 */

import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import { formatDistanceToNowStrict, format } from "date-fns";
import { STATES, severityColor, severitySoft } from "../design/tokens";

// ---------------------------------------------------------------------------
// Data
// ---------------------------------------------------------------------------

/** Run an async loader; re-run when deps change or reload() is called. */
export function useAsync(loader, deps = []) {
  const [state, setState] = useState({ data: null, error: null, loading: true });
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let alive = true;
    setState((s) => ({ ...s, loading: true }));
    loader()
      .then((data) => alive && setState({ data, error: null, loading: false }))
      .catch((error) => alive && setState({ data: null, error, loading: false }));
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  return { ...state, reload: () => setTick((t) => t + 1) };
}

// ---------------------------------------------------------------------------
// Formatting
// ---------------------------------------------------------------------------

export function money(value, currency = "USD") {
  if (value === null || value === undefined) return "—";
  const symbol = { USD: "$", CAD: "CA$", EUR: "€", GBP: "£" }[currency] ?? "";
  if (value >= 1e6) return `${symbol}${(value / 1e6).toFixed(value >= 1e7 ? 0 : 1)}M`;
  if (value >= 1e3) return `${symbol}${Math.round(value / 1e3)}k`;
  return `${symbol}${Math.round(value)}`;
}

export const since = (iso) => (iso ? formatDistanceToNowStrict(new Date(iso), { addSuffix: true }) : "—");
export const stamp = (iso, pattern = "d MMM yyyy, HH:mm") => (iso ? format(new Date(iso), pattern) : "—");
const ACTIONS = {
  disable_ad_account: "Disable AD account", enable_ad_account: "Re-enable AD account",
  revoke_kerberos_tickets: "Revoke Kerberos tickets", alert_administrator: "Alert administrator", log_only: "Log only",
};
export const actionLabel = (type) => ACTIONS[type] || type?.replaceAll("_", " ");
export const shortHash = (h, n = 10) => (h ? `${h.slice(0, n)}…${h.slice(-4)}` : "—");

// ---------------------------------------------------------------------------
// Layout
// ---------------------------------------------------------------------------

export function PageHeader({ title, lede, actions }) {
  return (
    <header className="page-header">
      <div>
        <h1 className="page-title">{title}</h1>
        {lede && <p className="page-lede">{lede}</p>}
      </div>
      {actions && <div className="row">{actions}</div>}
    </header>
  );
}

export function Panel({ title, note, actions, children, className = "", style, pad = true }) {
  return (
    <section className={`glass ${pad ? "panel" : ""} ${className}`} style={style}>
      {(title || actions) && (
        <div className="panel-head" style={pad ? undefined : { padding: "18px 22px 0" }}>
          <div>
            {title && <h2 className="panel-title">{title}</h2>}
            {note && <div className="panel-note">{note}</div>}
          </div>
          {actions && <div className="row panel-actions">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

// ---------------------------------------------------------------------------
// Pills
// ---------------------------------------------------------------------------

export function StatePill({ state, label }) {
  const s = STATES[state] || STATES.not_assessed;
  return (
    <span className="chip tinted" style={{ color: s.color }}>
      <span className="dot" />{label || s.label}
    </span>
  );
}

export function SeverityPill({ severity }) {
  return (
    <span className="chip tinted" style={{ color: severityColor(severity) }}>
      <span className="dot" />{severity ? severity[0].toUpperCase() + severity.slice(1) : "—"}
    </span>
  );
}

export function Tag({ children, tone }) {
  return <span className={tone ? "chip tinted" : "chip"} style={tone ? { color: tone } : undefined}>{children}</span>;
}

// ---------------------------------------------------------------------------
// Loss range: the p10-p90 band with the median marked, on a shared scale
// ---------------------------------------------------------------------------

export function RangeBar({ p10, p50, p90, max, currency, compact }) {
  const scale = (v) => `${Math.min(100, (100 * v) / Math.max(max, 1))}%`;
  return (
    <div style={{ minWidth: compact ? 140 : 200 }}>
      <div style={{ position: "relative", height: 8, borderRadius: 8, background: "var(--neutral-wash)" }}>
        <div style={{ position: "absolute", left: scale(p10), width: `calc(${scale(p90)} - ${scale(p10)})`, top: 0, bottom: 0,
                      borderRadius: 8, background: "color-mix(in srgb, var(--accent) 38%, transparent)" }} />
        <div style={{ position: "absolute", left: scale(p50), top: -4, width: 2, height: 16, borderRadius: 2,
                      background: "var(--accent)", transform: "translateX(-1px)" }} />
      </div>
      {!compact && (
        <div className="row num" style={{ justifyContent: "space-between", fontSize: 12, marginTop: 6, color: "var(--ink-3)" }}>
          <span>{money(p10, currency)}</span>
          <span style={{ color: "var(--ink)" }}>median {money(p50, currency)}</span>
          <span>{money(p90, currency)}</span>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Table
// ---------------------------------------------------------------------------

export function Table({ columns, rows, onRowClick, rowKey, empty }) {
  if (!rows?.length) return empty || <Empty title="Nothing to show yet" />;
  return (
    <div style={{ overflowX: "auto" }}>
      <table className="table">
        <thead>
          <tr>{columns.map((c) => <th key={c.key} style={{ width: c.width, textAlign: c.align }}>{c.label}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={rowKey ? rowKey(row) : i} className={onRowClick ? "clickable" : ""}
                onClick={onRowClick ? () => onRowClick(row) : undefined}
                tabIndex={onRowClick ? 0 : undefined}
                onKeyDown={onRowClick ? (e) => e.key === "Enter" && onRowClick(row) : undefined}>
              {columns.map((c) => <td key={c.key} style={{ textAlign: c.align }}>{c.render ? c.render(row) : row[c.key]}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ---------------------------------------------------------------------------
// States
// ---------------------------------------------------------------------------

export function Empty({ title, body, action }) {
  return (
    <div style={{ padding: "36px 12px", textAlign: "center" }}>
      <div style={{ fontWeight: 600, marginBottom: 6 }}>{title}</div>
      {body && <div className="muted" style={{ maxWidth: 460, margin: "0 auto 14px" }}>{body}</div>}
      {action}
    </div>
  );
}

export function Loading({ rows = 4 }) {
  return (
    <div className="stack" aria-busy="true">
      {Array.from({ length: rows }, (_, i) => <div key={i} className="skeleton" style={{ height: 18, width: `${92 - i * 9}%` }} />)}
    </div>
  );
}

export function ErrorNote({ error, retry }) {
  if (!error) return null;
  return (
    <div className="glass panel" style={{ borderColor: "color-mix(in srgb, var(--state-failing) 35%, transparent)" }}>
      <div style={{ fontWeight: 600, color: "var(--state-failing)" }}>This view could not load</div>
      <div className="muted" style={{ margin: "4px 0 12px" }}>{error.message}</div>
      {retry && <button className="btn sm" onClick={retry}>Try again</button>}
    </div>
  );
}

/** Render loading, error or the content for an async result. */
export function Async({ result, children, rows }) {
  if (result.error) return <ErrorNote error={result.error} retry={result.reload} />;
  if (result.loading && !result.data) return <Loading rows={rows} />;
  return children(result.data);
}

// ---------------------------------------------------------------------------
// Overlays
// ---------------------------------------------------------------------------

function useEscape(onClose) {
  useEffect(() => {
    const handler = (e) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [onClose]);
}

const FOCUSABLE = 'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), ' +
                  'textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/**
 * Keyboard behaviour every dialog shares: focus moves into the dialog when it
 * opens, Tab cycles inside it, and focus returns to whatever opened it once
 * it closes - so a keyboard user never loses their place on the page.
 */
function useDialogFocus(open, ref) {
  useEffect(() => {
    if (!open || !ref.current) return undefined;
    const opener = document.activeElement;
    const node = ref.current;
    const first = node.querySelector("[data-autofocus]") || node.querySelectorAll(FOCUSABLE)[0] || node;
    first.focus({ preventScroll: true });
    const trap = (e) => {
      if (e.key !== "Tab") return;
      const items = [...node.querySelectorAll(FOCUSABLE)].filter((el) => el.offsetParent !== null);
      if (!items.length) return;
      const [head, tail] = [items[0], items[items.length - 1]];
      if (e.shiftKey && document.activeElement === head) { e.preventDefault(); tail.focus(); }
      else if (!e.shiftKey && document.activeElement === tail) { e.preventDefault(); head.focus(); }
    };
    node.addEventListener("keydown", trap);
    return () => {
      node.removeEventListener("keydown", trap);
      if (opener && typeof opener.focus === "function" && document.contains(opener)) opener.focus({ preventScroll: true });
    };
  }, [open, ref]);
}

export function Drawer({ open, onClose, title, subtitle, children, actions }) {
  const ref = useRef(null);
  useEscape(onClose);
  useDialogFocus(open, ref);
  if (!open) return null;
  return createPortal(
    <>
      <div className="scrim" onClick={onClose} />
      <aside ref={ref} tabIndex={-1} className="drawer" role="dialog" aria-modal="true" aria-label={typeof title === "string" ? title : undefined}>
        <div className="drawer-head">
          <div className="row" style={{ alignItems: "flex-start" }}>
            <div style={{ flex: 1, minWidth: 0 }}>
              {subtitle && <div className="faint" style={{ fontSize: 12.5, marginBottom: 4 }}>{subtitle}</div>}
              <div className="serif" style={{ fontSize: 28, lineHeight: 1.12 }}>{title}</div>
            </div>
            <button className="btn icon ghost" onClick={onClose} aria-label="Close"><X size={18} /></button>
          </div>
          {actions && <div className="row" style={{ marginTop: 14 }}>{actions}</div>}
        </div>
        <div className="drawer-body">{children}</div>
      </aside>
    </>,
    document.body,
  );
}

export function Modal({ open, onClose, title, children, footer }) {
  const ref = useRef(null);
  useEscape(onClose);
  useDialogFocus(open, ref);
  if (!open) return null;
  return createPortal(
    <>
      <div className="scrim" onClick={onClose} />
      <div ref={ref} tabIndex={-1} className="modal" role="dialog" aria-modal="true" aria-label={title}>
        <div className="row" style={{ marginBottom: 16 }}>
          <div className="serif" style={{ fontSize: 26, flex: 1 }}>{title}</div>
          <button className="btn icon ghost" onClick={onClose} aria-label="Close"><X size={18} /></button>
        </div>
        {children}
        {footer && <div className="row" style={{ justifyContent: "flex-end", marginTop: 20 }}>{footer}</div>}
      </div>
    </>,
    document.body,
  );
}

// ---------------------------------------------------------------------------
// Toasts
// ---------------------------------------------------------------------------

const ToastContext = createContext(() => {});
export const useToast = () => useContext(ToastContext);

export function ToastProvider({ children }) {
  const [toasts, setToasts] = useState([]);
  const id = useRef(0);
  const push = useCallback((message, tone = "ok") => {
    const key = ++id.current;
    setToasts((t) => [...t, { key, message, tone }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.key !== key)), 4200);
  }, []);
  return (
    <ToastContext.Provider value={push}>
      {children}
      {createPortal(
        <div className="toast-stack" role="status" aria-live="polite">
          {toasts.map((t) => (
            <div key={t.key} className="glass raised toast"
                 style={{ borderColor: t.tone === "error" ? "color-mix(in srgb, var(--state-failing) 45%, transparent)" : undefined }}>
              <span style={{ color: t.tone === "error" ? "var(--state-failing)" : "var(--ink)" }}>{t.message}</span>
            </div>
          ))}
        </div>,
        document.body,
      )}
    </ToastContext.Provider>
  );
}

// ---------------------------------------------------------------------------
// Small pieces
// ---------------------------------------------------------------------------

export function Segmented({ options, value, onChange, label }) {
  return (
    <div className="segmented" role="group" aria-label={label}>
      {options.map((o) => (
        <button key={o.value} aria-pressed={value === o.value} onClick={() => onChange(o.value)}>{o.label}</button>
      ))}
    </div>
  );
}

export function KeyValue({ items }) {
  return (
    <dl style={{ display: "grid", gridTemplateColumns: "minmax(120px, 34%) 1fr", rowGap: 10, columnGap: 16, fontSize: 13.5 }}>
      {items.filter(Boolean).map(([k, v]) => (
        <div key={k} style={{ display: "contents" }}>
          <dt className="faint">{k}</dt>
          <dd style={{ minWidth: 0, overflowWrap: "anywhere" }}>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function SectionLabel({ children }) {
  return <h3 style={{ fontSize: 13, fontWeight: 600, color: "var(--ink-2)", margin: "22px 0 10px" }}>{children}</h3>;
}
