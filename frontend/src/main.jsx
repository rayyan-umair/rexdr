/**
 * rexdr - Frontend
 * main.jsx - React application entry point
 *
 * Author  : Rayyan Umair
 * Date    : 2026-06-20
 * Updated : 2026-12-08 - REXDR v2: an in-memory router for hosted previews
 *           (VITE_ROUTER=memory); real deployments keep BrowserRouter.
 * Purpose : Mounts the React tree, wraps App in the router, and loads
 *           global styles. Nothing else lives here - this file does
 *           exactly one job.
 *
 * --- Part of the REXDR platform. ---
 */

import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter, MemoryRouter } from "react-router-dom";
import App from "./App";
import "./design/global.css";

// A hosted preview runs inside a frame that only passes a plain #name, so it
// keeps the route in memory; every real deployment uses ordinary URLs.
const Router = import.meta.env.VITE_ROUTER === "memory" ? MemoryRouter : BrowserRouter;

ReactDOM.createRoot(document.getElementById("root")).render(
  <React.StrictMode>
    <Router>
      <App />
    </Router>
  </React.StrictMode>
);