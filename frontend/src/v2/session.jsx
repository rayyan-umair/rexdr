/**
 * rexdr - Frontend
 * v2/session.jsx - Session and theme state
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : Knows who is signed in (asking the gateway on load, and
 *           returning to sign-in the moment any request reports an ended
 *           session) and which theme is active. The theme follows the
 *           operating system until a person picks one, then remembers it.
 * Updated : 2026-12-09 - Effects level: "full" glass or "reduced" (solid
 *           panes, no blur). Unset follows the system's reduce-transparency
 *           setting; a person's choice is remembered on this browser.
 *
 * --- Part of the REXDR platform. ---
 */

import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { gateway } from "../lib/api";
import { isDemo, setDemo } from "../lib/demo";

const SessionContext = createContext(null);
export const useSession = () => useContext(SessionContext);

const THEME_KEY = "rexdr.theme";
const EFFECTS_KEY = "rexdr.effects";

function initialEffects() {
  try {
    const saved = window.localStorage.getItem(EFFECTS_KEY);
    if (saved === "reduced" || saved === "full") return saved;
  } catch { /* storage blocked */ }
  return null; // follow the operating system
}

export function systemPrefersReduced() {
  return Boolean(window.matchMedia?.("(prefers-reduced-transparency: reduce)").matches);
}

function initialTheme() {
  try {
    const saved = window.localStorage.getItem(THEME_KEY);
    if (saved === "obsidian" || saved === "platinum") return saved;
  } catch { /* storage blocked */ }
  // A host page (such as an embedding viewer) may already say light or dark.
  const host = document.documentElement.dataset.theme;
  if (host === "light") return "platinum";
  if (host === "dark") return "obsidian";
  return window.matchMedia?.("(prefers-color-scheme: light)").matches ? "platinum" : "obsidian";
}

export function SessionProvider({ children }) {
  const [user, setUser] = useState(null);
  const [checking, setChecking] = useState(true);
  const [theme, setThemeState] = useState(initialTheme);

  useEffect(() => { document.documentElement.dataset.look = theme; }, [theme]);

  const [effects, setEffectsState] = useState(initialEffects);
  useEffect(() => {
    const root = document.documentElement;
    if (effects) root.dataset.effects = effects;
    else delete root.dataset.effects;
  }, [effects]);
  const setEffects = useCallback((next) => {
    setEffectsState(next);
    try { window.localStorage.setItem(EFFECTS_KEY, next); } catch { /* storage blocked */ }
  }, []);
  const reduced = effects ? effects === "reduced" : systemPrefersReduced();

  // Follow a host page's light/dark switch (an embedding viewer sets
  // data-theme on the root) until the person picks a look themselves.
  const chosen = useRef(false);
  useEffect(() => {
    const root = document.documentElement;
    const observer = new MutationObserver(() => {
      if (chosen.current) return;
      if (root.dataset.theme === "light") setThemeState("platinum");
      if (root.dataset.theme === "dark") setThemeState("obsidian");
    });
    observer.observe(root, { attributes: true, attributeFilter: ["data-theme"] });
    return () => observer.disconnect();
  }, []);

  const setTheme = useCallback((next) => {
    chosen.current = true;
    setThemeState(next);
    try { window.localStorage.setItem(THEME_KEY, next); } catch { /* storage blocked */ }
  }, []);

  const refresh = useCallback(async () => {
    try { setUser(await gateway.me()); } catch { setUser(null); }
    setChecking(false);
  }, []);

  useEffect(() => {
    refresh();
    const onSignedOut = () => setUser(null);
    window.addEventListener("rexdr:signed-out", onSignedOut);
    return () => window.removeEventListener("rexdr:signed-out", onSignedOut);
  }, [refresh]);

  const signOut = useCallback(async () => {
    if (isDemo()) setDemo(false);
    else await gateway.logout().catch(() => {});
    setUser(null);
  }, []);

  const role = user?.session_role || user?.role;
  const can = (...roles) => role === "admin" || roles.includes(role);
  // a hosted organisation sees its own assurance data, not the provider's operations
  const hosted = !!user?.tenant_id && user.tenant_id !== "default";

  return (
    <SessionContext.Provider value={{ user, role, can, hosted, checking, refresh, signOut, theme, setTheme,
                                      reduced, setEffects, demo: isDemo() }}>
      {children}
    </SessionContext.Provider>
  );
}
