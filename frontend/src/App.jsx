/**
 * rexdr - Frontend
 * App.jsx - Root application shell
 *
 * Author  : Rayyan Umair
 * Date    : 2026-07-02
 * Updated : 2026-12-13 - The setup wizard at /setup.
 * Updated : 2026-12-08 - REXDR v2. Sessions (sign-in gate), themes, the v2
 *           assurance and operations pages, and the v1 engine views kept
 *           under Detections. Pages load lazily so the first paint stays
 *           fast as the product grows. Holds the phone navigation drawer's
 *           open state, and moves the lamp reflected on the glass.
 * Purpose : Composes the persistent frame - navigation rail, top bar and the
 *           routed page - around React Router. This is the one place that
 *           assembles every other piece into the REXDR application.
 *
 * --- Part of the REXDR platform. ---
 */

import { Suspense, lazy, useCallback, useEffect, useState } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { PageBoundary } from "./v2/PageBoundary";
import { SessionProvider, useSession } from "./v2/session";
import { Sidebar, TopBar } from "./v2/Shell";
import { Watermark } from "./v2/Seal";
import { Loading, ToastProvider } from "./v2/ui";
import Login from "./v2/pages/Login";

const Overview = lazy(() => import("./v2/pages/Overview"));
const Controls = lazy(() => import("./v2/pages/Controls"));
const Coverage = lazy(() => import("./v2/pages/Coverage"));
const Evidence = lazy(() => import("./v2/pages/Evidence"));
const Risk = lazy(() => import("./v2/pages/Risk"));
const TimeMachine = lazy(() => import("./v2/pages/TimeMachine"));
const Attestations = lazy(() => import("./v2/pages/Attestations"));
const Governance = lazy(() => import("./v2/pages/Governance"));
const Reports = lazy(() => import("./v2/pages/Reports"));
const Response = lazy(() => import("./v2/pages/Response"));
const Detections = lazy(() => import("./v2/pages/Detections"));
const Sources = lazy(() => import("./v2/pages/Sources"));
const Assistant = lazy(() => import("./v2/pages/Assistant"));
const Admin = lazy(() => import("./v2/pages/Admin"));
const Setup = lazy(() => import("./v2/pages/Setup"));

/**
 * One lamp is reflected across all the glass. Its position follows the
 * pointer through a single root variable, so every pane's reflection moves
 * together. Skipped when reduced motion is requested.
 */
function useLampReflection() {
  useEffect(() => {
    if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) return undefined;
    const root = document.documentElement;
    let frame = 0;
    const move = (e) => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        root.style.setProperty("--px", (e.clientX / window.innerWidth).toFixed(3));
        root.style.setProperty("--py", (e.clientY / window.innerHeight).toFixed(3));
      });
    };
    window.addEventListener("pointermove", move, { passive: true });
    return () => { window.removeEventListener("pointermove", move); cancelAnimationFrame(frame); };
  }, []);
}

function Frame() {
  const { user, checking } = useSession();
  useLampReflection();
  const [navOpen, setNavOpen] = useState(false);
  const { pathname } = useLocation();
  const closeNav = useCallback(() => setNavOpen(false), []);
  if (checking) return <div style={{ display: "grid", placeItems: "center", height: "100vh" }} className="faint">Opening REXDR…</div>;
  if (!user) return <Login />;
  return (
    <div className="shell">
      <a className="skip-link" href="#content">Skip to content</a>
      <Watermark />
      <Sidebar open={navOpen} onClose={closeNav} />
      <div className="main">
        <TopBar onMenu={() => setNavOpen(true)} menuOpen={navOpen} />
        <main className="page" id="content" tabIndex={-1}>
          <PageBoundary path={pathname}>
          <Suspense fallback={<div className="page-inner" style={{ paddingTop: 40 }}><Loading rows={6} /></div>}>
            <Routes>
              <Route path="/" element={<Overview />} />
              <Route path="/controls" element={<Controls />} />
              <Route path="/coverage" element={<Coverage />} />
              <Route path="/evidence" element={<Evidence />} />
              <Route path="/risk" element={<Risk />} />
              <Route path="/time-machine" element={<TimeMachine />} />
              <Route path="/attestations" element={<Attestations />} />
              <Route path="/governance" element={<Governance />} />
              <Route path="/reports" element={<Reports />} />
              <Route path="/response" element={<Response />} />
              <Route path="/detections/:engineId" element={<Detections />} />
              <Route path="/sources" element={<Sources />} />
              <Route path="/assistant" element={<Assistant />} />
              <Route path="/admin" element={<Admin />} />
              <Route path="/setup/:step?" element={<Setup />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </Suspense>
          </PageBoundary>
        </main>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <SessionProvider>
      <ToastProvider>
        <Frame />
      </ToastProvider>
    </SessionProvider>
  );
}
