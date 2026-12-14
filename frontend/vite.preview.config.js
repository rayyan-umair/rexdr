/**
 * rexdr - Frontend
 * vite.preview.config.js - Build config for the single-file hosted preview
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : Builds the demo workspace as one self-contained HTML file -
 *           scripts, styles and fonts inlined - so the console can be shown
 *           inside a sandboxed frame that may refuse to fetch even its own
 *           files. Routing stays in memory and every answer comes from the
 *           in-browser demo data. Production builds use vite.config.js.
 *
 *           npm run build:preview   ->  dist-preview/index.html
 *
 * --- Part of the REXDR v2 platform. ---
 */

import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { viteSingleFile } from "vite-plugin-singlefile";
import { readFileSync } from "node:fs";

// The tab icon travels inside the page too, as a data URI.
const inlineFavicon = {
  name: "rexdr-inline-favicon",
  transformIndexHtml(html) {
    const svg = readFileSync(new URL("./public/favicon.svg", import.meta.url), "utf8");
    const icon = `href="data:image/svg+xml,${encodeURIComponent(svg)}"`;
    const search = '<meta name="claude:search" content="A clickable demo of the REXDR control assurance console, ' +
      'filled with sample data for a fictional credit union. Browse a live mosaic of ISO 27001 and NIST CSF ' +
      'controls, open any control to see its tests and sealed evidence, and explore risk, evidence, Time Machine, ' +
      'response approvals and reports. A dark or light glass dashboard, similar to a GRC or compliance platform." />';
    return html.replace('href="/favicon.svg"', icon).replace('href="./favicon.svg"', icon)
               .replace("</title>", `</title>\n    ${search}`);
  },
};

export default defineConfig({
  plugins: [react(), inlineFavicon, viteSingleFile({ removeViteModuleLoader: true })],
  publicDir: false,
  define: {
    "import.meta.env.VITE_DEMO": JSON.stringify("1"),
    "import.meta.env.VITE_ROUTER": JSON.stringify("memory"),
  },
  build: {
    outDir: "dist-preview",
    sourcemap: false,
    assetsInlineLimit: 100_000_000,
    cssCodeSplit: false,
  },
});
