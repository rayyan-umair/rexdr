/**
 * rexdr - Frontend
 * design/tokens.js - Design token system
 *
 * Author  : Rayyan Umair
 * Date    : 2026-06-20
 * Updated : 2026-12-08 - REXDR v2. Every token now resolves to a CSS custom
 *           property defined per theme in design/theme.css, so the obsidian
 *           (dark) and platinum (light) themes switch instantly and the v1
 *           engine views inherit both without being rewritten. alpha() makes
 *           translucent variants of any token safely - the v1 habit of
 *           appending hex alpha to a colour string does not work with CSS
 *           variables. Added assurance state colours and v2 type families.
 * Purpose : The single source of truth for every colour, font, spacing and
 *           radius value used across the REXDR frontend. No component
 *           hardcodes a hex value - everything pulls from here.
 *
 * --- Part of the REXDR platform. ---
 */

const v = (name) => `var(--${name})`;

export const colors = {
  // Surfaces
  background:    v("bg"),
  surface:       v("glass"),
  surfaceRaised: v("glass-raised"),
  surfaceHover:  v("glass-hover"),
  border:        v("hairline"),
  borderStrong:  v("hairline-strong"),

  // Text
  textPrimary:   v("ink"),
  textSecondary: v("ink-2"),
  textTertiary:  v("ink-3"),

  // Accent
  accent:        v("accent"),
  accentDim:     v("accent-deep"),
  accentSoft:    v("accent-wash"),
  steel:         v("steel"),

  // Severity
  critical:      v("sev-critical"),
  criticalSoft:  v("sev-critical-wash"),
  high:          v("sev-high"),
  highSoft:      v("sev-high-wash"),
  medium:        v("sev-medium"),
  mediumSoft:    v("sev-medium-wash"),
  low:           v("sev-low"),
  lowSoft:       v("sev-low-wash"),
  info:          v("ink-3"),
  infoSoft:      v("neutral-wash"),
  success:       v("state-passing"),
  successSoft:   v("state-passing-wash"),
};

/** Control health states - the vocabulary of the whole assurance side. */
export const STATES = {
  passing:        { label: "Passing",        color: v("state-passing"),  wash: v("state-passing-wash") },
  excepted:       { label: "Excepted",       color: v("state-excepted"), wash: v("state-excepted-wash") },
  at_risk:        { label: "At risk",        color: v("state-atrisk"),   wash: v("state-atrisk-wash") },
  failing:        { label: "Failing",        color: v("state-failing"),  wash: v("state-failing-wash") },
  not_assessed:   { label: "Not assessed",   color: v("state-none"),     wash: v("neutral-wash") },
  not_applicable: { label: "Not applicable", color: v("ink-3"),          wash: "transparent" },
};

/** Translucent variant of any token or colour: alpha(colors.accent, 30) -> 30% opacity. */
export const alpha = (color, percent) => `color-mix(in srgb, ${color} ${percent}%, transparent)`;

export const severityColor = (severity) => {
  const map = { critical: colors.critical, high: colors.high, medium: colors.medium, low: colors.low, info: colors.info };
  return map[severity?.toLowerCase()] || colors.info;
};

export const severitySoft = (severity) => {
  const map = { critical: colors.criticalSoft, high: colors.highSoft, medium: colors.mediumSoft,
                low: colors.lowSoft, info: colors.infoSoft };
  return map[severity?.toLowerCase()] || colors.infoSoft;
};

export const fonts = {
  display: "'Onest Variable', 'Segoe UI', system-ui, sans-serif",
  body:    "'Onest Variable', 'Segoe UI', system-ui, sans-serif",
  mono:    "'Geist Mono Variable', ui-monospace, 'Cascadia Mono', monospace, 'Cascadia Mono', monospace",
};

export const radius = { sm: "6px", md: "10px", lg: "14px", xl: "18px", full: "999px" };

export const spacing = { xs: "4px", sm: "8px", md: "12px", lg: "16px", xl: "24px", xxl: "32px", xxxl: "48px" };

export const shadow = {
  sm:   "var(--shadow-sm)",
  md:   "var(--shadow-md)",
  lg:   "var(--shadow-lg)",
  glow: "0 0 0 1px var(--accent-wash)",
};

export const ENGINES = {
  windows_event:   { label: "Windows Event",       short: "WIN",   icon: "MonitorCheck" },
  network_flow:    { label: "Network Flow",        short: "NET",   icon: "Activity" },
  siem:            { label: "SIEM Correlation",    short: "SIEM",  icon: "GitMerge" },
  dns:             { label: "DNS Behavioral",      short: "DNS",   icon: "Globe" },
  identity:        { label: "Active Directory",    short: "AD",    icon: "Fingerprint" },
  response:        { label: "Incident Response",   short: "IR",    icon: "ShieldAlert" },
  asset_discovery: { label: "Network Discovery",   short: "DISC",  icon: "Radar" },
  vulnerability:   { label: "Vulnerability Intel", short: "VULN",  icon: "Bug" },
  cloud_sources:   { label: "Cloud & Identity",    short: "CLOUD", icon: "Cloud" },
  intel:           { label: "Threat Intelligence", short: "INTEL", icon: "Radio" },
};

export const ENGINE_PORTS = {
  windows_event: 8000, network_flow: 8001, siem: 8002, dns: 8003, identity: 8004,
  response: 8005, asset_discovery: 8006, vulnerability: 8007,
};
