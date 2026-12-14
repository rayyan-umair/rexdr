/**
 * rexdr - Frontend
 * v2/Seal.jsx - Guilloché line-work, the assurance seal and the monogram
 *
 * Author  : Rayyan Umair
 * Date    : 2026-12-08
 * Purpose : The one ornament in the product, taken from security printing:
 *           guilloché - the interlaced engraved curves on banknotes and
 *           certificates that exist to make forgery visible. guilloche()
 *           generates the curves; <Seal> uses them to frame the readiness
 *           score with a microtext ring and a polished-chrome arc that fills
 *           to the score, its highlights turning with the pointer;
 *           <Watermark> lays a faint rosette behind every page; <Monogram>
 *           is the mark in the navigation. Everything is drawn from maths at
 *           runtime, so it stays crisp at any size and in both themes.
 *
 * --- Part of the REXDR v2 platform. ---
 */

import { useEffect, useId, useMemo, useRef, useState } from "react";

// ---------------------------------------------------------------------------
// Geometry
// ---------------------------------------------------------------------------

/**
 * A band of phase-shifted wave circles - the classic guilloché weave.
 * radius r, wave amplitude a, n lobes per turn, `strands` interlaced curves.
 * Returns SVG path strings centred on (cx, cy).
 */
export function guilloche({ cx = 200, cy = 200, r, a, n, strands, samples = 360, twist = 0 }) {
  const paths = [];
  for (let s = 0; s < strands; s += 1) {
    // spread the strands over a full wave so they cross each other: the weave
    const phase = (s / strands) * Math.PI * 2 * (1 + twist);
    let d = "";
    for (let i = 0; i <= samples; i += 1) {
      const t = (i / samples) * Math.PI * 2;
      const rr = r + a * Math.sin(n * t + phase) + (a * 0.28) * Math.sin((n * 3) * t - phase);
      const x = cx + rr * Math.cos(t);
      const y = cy + rr * Math.sin(t);
      d += `${i ? "L" : "M"}${x.toFixed(2)} ${y.toFixed(2)}`;
    }
    paths.push(`${d}Z`);
  }
  return paths;
}

/** An epitrochoid rosette - the flower at the centre of a banknote. */
export function rosette({ cx = 200, cy = 200, R, r, d, turns, samples = 1400 }) {
  let path = "";
  for (let i = 0; i <= samples; i += 1) {
    const t = (i / samples) * Math.PI * 2 * turns;
    const x = cx + (R + r) * Math.cos(t) - d * Math.cos(((R + r) / r) * t);
    const y = cy + (R + r) * Math.sin(t) - d * Math.sin(((R + r) / r) * t);
    path += `${i ? "L" : "M"}${x.toFixed(2)} ${y.toFixed(2)}`;
  }
  return path;
}

const reduceMotion = () => window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

// ---------------------------------------------------------------------------
// Foil gradient that turns with the pointer, like a hologram under a lamp
// ---------------------------------------------------------------------------

function useFoilAngle(ref) {
  const [angle, setAngle] = useState(35);
  useEffect(() => {
    const node = ref.current;
    if (!node || reduceMotion()) return undefined;
    let frame = 0;
    const move = (e) => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        const box = node.getBoundingClientRect();
        const dx = e.clientX - (box.left + box.width / 2);
        const dy = e.clientY - (box.top + box.height / 2);
        setAngle((Math.atan2(dy, dx) * 180) / Math.PI + 90);
      });
    };
    window.addEventListener("pointermove", move, { passive: true });
    return () => { window.removeEventListener("pointermove", move); cancelAnimationFrame(frame); };
  }, [ref]);
  return angle;
}

function FoilGradient({ id, angle }) {
  return (
    <linearGradient id={id} gradientUnits="objectBoundingBox" gradientTransform={`rotate(${angle.toFixed(1)} 0.5 0.5)`}>
      {/* polished chrome: bright and dark bands that turn with the light */}
      <stop offset="0" stopColor="var(--chrome-1)" />
      <stop offset="0.22" stopColor="var(--chrome-2)" />
      <stop offset="0.46" stopColor="var(--chrome-3)" />
      <stop offset="0.72" stopColor="var(--chrome-4)" />
      <stop offset="1" stopColor="var(--chrome-5)" />
    </linearGradient>
  );
}

// ---------------------------------------------------------------------------
// Count-up for the one figure that deserves it
// ---------------------------------------------------------------------------

function useCountUp(target, ms = 1200) {
  const [value, setValue] = useState(() => (reduceMotion() ? target : 0));
  useEffect(() => {
    if (reduceMotion()) { setValue(target); return undefined; }
    let frame = 0;
    const start = performance.now();
    const from = 0;
    const tick = (now) => {
      const k = Math.min(1, (now - start) / ms);
      const eased = 1 - (1 - k) ** 4;
      setValue(from + (target - from) * eased);
      if (k < 1) frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [target, ms]);
  return value;
}

// ---------------------------------------------------------------------------
// The assurance seal
// ---------------------------------------------------------------------------

/**
 * score     0-100, drawn as the foil arc and the central figure
 * caption   one short line under the figure
 * microtext the line engraved around the rim (repeated to fill it)
 */
export function Seal({ score = 0, caption, microtext = "", size = 320 }) {
  const wrap = useRef(null);
  const uid = useId().replace(/:/g, "");
  const angle = useFoilAngle(wrap);
  const shown = useCountUp(score);
  const [drawn, setDrawn] = useState(reduceMotion());
  useEffect(() => { const t = setTimeout(() => setDrawn(true), 60); return () => clearTimeout(t); }, []);

  const art = useMemo(() => ({
    band: guilloche({ r: 184, a: 6, n: 30, strands: 12, samples: 900 }),
    inner: guilloche({ r: 131, a: 3.2, n: 48, strands: 8, samples: 960 }),
  }), []);

  const ticks = useMemo(() => Array.from({ length: 60 }, (_, i) => {
    const t = (i / 60) * Math.PI * 2 - Math.PI / 2;
    const long = i % 5 === 0;
    const r1 = 141, r2 = long ? 133 : 137;
    return { x1: 200 + r1 * Math.cos(t), y1: 200 + r1 * Math.sin(t), x2: 200 + r2 * Math.cos(t), y2: 200 + r2 * Math.sin(t), long };
  }), []);

  const rim = microtext ? `${microtext} · `.repeat(Math.ceil(170 / (microtext.length + 3))) : "";
  const pct = Math.max(0, Math.min(100, score));
  const whole = Math.floor(shown);
  const decimal = (shown % 1).toFixed(1).slice(1);

  return (
    <figure ref={wrap} className="seal" style={{ "--seal": `${size}px` }}
            aria-label={`Readiness ${score}%`} role="img">
      <svg viewBox="0 0 400 400" width="100%" height="100%" aria-hidden="true">
        <defs>
          <FoilGradient id={`foil-${uid}`} angle={angle} />
          <radialGradient id={`plate-${uid}`} cx="0.5" cy="0.42" r="0.6">
            <stop offset="0" stopColor="var(--glass-raised)" />
            <stop offset="1" stopColor="var(--glass)" />
          </radialGradient>
          <linearGradient id={`dome-${uid}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stopColor="#fff" stopOpacity="0.16" />
            <stop offset="0.5" stopColor="#fff" stopOpacity="0.02" />
            <stop offset="1" stopColor="#fff" stopOpacity="0" />
          </linearGradient>
          <clipPath id={`face-${uid}`}><circle cx="200" cy="200" r="126" /></clipPath>
          <path id={`rim-${uid}`} d="M200 200 m-160 0 a160 160 0 1 1 320 0 a160 160 0 1 1 -320 0" />
        </defs>

        <g className="seal-band">
          {art.band.map((d, i) => <path key={i} d={d} className="seal-line" />)}
        </g>
        <circle cx="200" cy="200" r="170" className="seal-rule" />
        <text className="seal-micro"><textPath href={`#rim-${uid}`}>{rim}</textPath></text>
        <circle cx="200" cy="200" r="151" className="seal-rule" />

        {/* the score arc: track, then foil */}
        <circle cx="200" cy="200" r="146" className="seal-track" />
        <circle cx="200" cy="200" r="146" pathLength="100" stroke={`url(#foil-${uid})`}
                className="seal-arc" style={{ strokeDashoffset: drawn ? 100 - pct : 100 }}
                transform="rotate(-90 200 200)" />
        {ticks.map((t, i) => <line key={i} {...t} className={`seal-tick${t.long ? " long" : ""}`} />)}

        <circle cx="200" cy="200" r="126" fill={`url(#plate-${uid})`} className="seal-plate" />
        <g className="seal-inner">
          {art.inner.map((d, i) => <path key={i} d={d} className="seal-line inner" />)}
        </g>
        {/* the glass dome over the face: a specular crescent from the top */}
        <ellipse cx="200" cy="128" rx="150" ry="92" fill={`url(#dome-${uid})`} clipPath={`url(#face-${uid})`} className="seal-dome" />
      </svg>
      <figcaption className="seal-face">
        <span className="seal-figure num">{whole}<span className="seal-dec">{decimal}</span><span className="seal-pct">%</span></span>
        {caption && <span className="seal-caption">{caption}</span>}
      </figcaption>
    </figure>
  );
}

// ---------------------------------------------------------------------------
// Page watermark and navigation monogram
// ---------------------------------------------------------------------------

export function Watermark() {
  const art = useMemo(() => ({
    a: guilloche({ r: 300, a: 14, n: 22, strands: 14, samples: 1100 }),
    b: guilloche({ r: 226, a: 9, n: 34, strands: 10, samples: 1100 }),
    c: rosette({ R: 96, r: 8, d: 88, turns: 4, samples: 2400 }),
  }), []);
  return (
    <svg className="watermark" viewBox="-200 -200 800 800" aria-hidden="true">
      {art.a.map((d, i) => <path key={`a${i}`} d={d} />)}
      {art.b.map((d, i) => <path key={`b${i}`} d={d} />)}
      <path d={art.c} />
    </svg>
  );
}

export function Monogram({ size = 30 }) {
  const uid = useId().replace(/:/g, "");
  const band = useMemo(() => guilloche({ cx: 50, cy: 50, r: 44, a: 2.6, n: 18, strands: 5, samples: 360 }), []);
  return (
    <svg width={size} height={size} viewBox="0 0 100 100" aria-hidden="true" className="monogram">
      <defs><FoilGradient id={`mfoil-${uid}`} angle={35} /></defs>
      {band.map((d, i) => <path key={i} d={d} fill="none" stroke={`url(#mfoil-${uid})`} strokeWidth="0.9" opacity="0.9" />)}
      <circle cx="50" cy="50" r="36" fill="var(--glass-solid)" stroke="var(--hairline-strong)" strokeWidth="1" />
      <text x="50" y="66" textAnchor="middle" className="monogram-r">R</text>
    </svg>
  );
}
