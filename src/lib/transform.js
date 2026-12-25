/**
 * Transform raw API responses into compact view models for the popup.
 * Pure functions: defensive against missing fields and unexpected types.
 */

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export const CATEGORY_LABELS = Object.freeze({
  cms: "CMS",
  ecommerce: "Ecommerce",
  ecommerce_payments: "Ecommerce & Payments",
  payments: "Payments",
  analytics: "Analytics",
  analytics_observability: "Analytics & Observability",
  marketing: "Marketing",
  marketing_automation: "Marketing Automation",
  ads_pixels: "Ads & Pixels",
  cdn: "CDN",
  cdn_hosting: "CDN & Hosting",
  hosting: "Hosting",
  framework: "Frameworks",
  frameworks: "Frameworks",
  js_framework: "JavaScript Frameworks",
  javascript_frameworks: "JavaScript Frameworks",
  ui_framework: "UI Frameworks",
  web_server: "Web Servers",
  programming_language: "Programming Languages",
  security: "Security",
  auth_identity: "Auth & Identity",
  email: "Email",
  email_infrastructure: "Email Infrastructure",
  dns_provider: "DNS Providers",
  support_chat: "Support & Chat",
  customer_support: "Customer Support",
  business_saas: "Business SaaS",
  fonts: "Fonts",
  tag_manager: "Tag Managers",
  video: "Video",
  search: "Search",
  database: "Databases",
  crm: "CRM",
  consent: "Consent Management",
  monitoring: "Monitoring",
  builder: "Website Builders",
  other: "Other",
});

export function categoryLabel(key) {
  const k = String(key || "other");
  if (CATEGORY_LABELS[k]) return CATEGORY_LABELS[k];
  return k
    .split(/[_\-\s]+/)
    .filter(Boolean)
    .map((w) => (w.length <= 3 && /^(cms|cdn|crm|dns|seo|ui|js|ai|api|sdk)$/i.test(w) ? w.toUpperCase() : w.charAt(0).toUpperCase() + w.slice(1)))
    .join(" ");
}

function isObj(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function num(v) {
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

function str(v) {
  return typeof v === "string" && v.trim() ? v.trim() : null;
}

function failure(result, fallback) {
  if (!result) return { ok: false, message: fallback || "No data." };
  if (!result.ok) return { ok: false, message: result.message || fallback || "Request failed.", code: result.code };
  if (!isObj(result.data)) return { ok: false, message: "The API returned an unexpected response." };
  return null;
}

export function gradeTone(grade) {
  const g = String(grade || "").toUpperCase();
  if (g.startsWith("A")) return "good";
  if (g.startsWith("B")) return "ok";
  if (g.startsWith("C")) return "warn";
  if (g.startsWith("D") || g.startsWith("F")) return "bad";
  return "muted";
}

export function formatDate(iso) {
  const s = str(iso);
  if (!s) return null;
  const d = new Date(s);
  if (Number.isNaN(d.getTime())) return null;
  return d.toISOString().slice(0, 10);
}

export function formatAge(days) {
  const n = num(days);
  if (n === null || n < 0) return null;
  const years = Math.floor(n / 365.25);
  const months = Math.floor((n - years * 365.25) / 30.44);
  if (years <= 0 && months <= 0) return Math.round(n) + " days";
  if (years <= 0) return months + (months === 1 ? " month" : " months");
  return years + (years === 1 ? " year" : " years") + (months > 0 ? ", " + months + (months === 1 ? " month" : " months") : "");
}

export function formatDays(days) {
  const n = num(days);
  if (n === null) return null;
  if (n < 0) return "expired " + Math.abs(Math.round(n)) + " days ago";
  if (n === 0) return "today";
  return "in " + Math.round(n) + (Math.round(n) === 1 ? " day" : " days");
}

/** Security audit -> view model. */
export function transformSecurity(result) {
  const f = failure(result, "Security audit unavailable.");
  if (f) return f;
  const d = result.data;
  const sh = isObj(d.security_headers) ? d.security_headers : {};
  const hsts = isObj(sh.strict_transport_security) ? sh.strict_transport_security : {};
  const csp = isObj(sh.content_security_policy) ? sh.content_security_policy : {};
  const cookies = isObj(d.cookies) ? d.cookies : {};
  const dns = isObj(d.dns) ? d.dns : {};
  const caa = isObj(dns.caa) ? dns.caa : {};
  const ct = isObj(d.certificate_transparency) ? d.certificate_transparency : {};

  const checks = [];

  // HSTS
  if (hsts.present) {
    const bits = [];
    if (num(hsts.max_age_days) !== null) bits.push(Math.round(hsts.max_age_days) + " days");
    if (hsts.include_subdomains) bits.push("includeSubDomains");
    if (hsts.preload) bits.push("preload");
    checks.push({ label: "HSTS", value: bits.length ? bits.join(" · ") : "Enabled", state: hsts.valid === false || hsts.max_age_ok === false ? "warn" : "good" });
  } else {
    checks.push({ label: "HSTS", value: "Missing", state: "bad" });
  }

  // CSP
  if (csp.present) {
    const bits = [];
    if (num(csp.directive_count) !== null) bits.push(csp.directive_count + " directives");
    if (csp.unsafe_inline) bits.push("unsafe-inline");
    if (csp.unsafe_eval) bits.push("unsafe-eval");
    const weak = Boolean(csp.unsafe_inline || csp.unsafe_eval || csp.wildcard);
    checks.push({ label: "CSP", value: bits.length ? bits.join(" · ") : "Present", state: weak ? "warn" : "good" });
  } else if (csp.report_only_present) {
    checks.push({ label: "CSP", value: "Report-only", state: "warn" });
  } else {
    checks.push({ label: "CSP", value: "Missing", state: "bad" });
  }

  // Cookies
  const cookieCount = num(cookies.count) ?? (Array.isArray(cookies.cookies) ? cookies.cookies.length : 0);
  if (!cookieCount) {
    checks.push({ label: "Cookies", value: "None set", state: "muted" });
  } else {
    const issues = [];
    const ms = Array.isArray(cookies.missing_secure) ? cookies.missing_secure.length : 0;
    const mh = Array.isArray(cookies.missing_httponly) ? cookies.missing_httponly.length : 0;
    const msa = Array.isArray(cookies.missing_samesite) ? cookies.missing_samesite.length : 0;
    if (ms) issues.push(ms + " without Secure");
    if (mh) issues.push(mh + " without HttpOnly");
    if (msa) issues.push(msa + " without SameSite");
    checks.push({
      label: "Cookies",
      value: cookieCount + (cookieCount === 1 ? " cookie" : " cookies") + (issues.length ? " · " + issues.join(", ") : " · flags OK"),
      state: ms ? "bad" : issues.length ? "warn" : "good",
    });
  }

  // CAA
  if (caa.configured) {
    const cas = Array.isArray(caa.authorized_cas) ? caa.authorized_cas.filter((c) => typeof c === "string") : [];
    checks.push({ label: "CAA", value: cas.length ? cas.slice(0, 3).join(", ") + (cas.length > 3 ? " +" + (cas.length - 3) : "") : "Configured", state: "good" });
  } else {
    checks.push({ label: "CAA", value: dns.status && dns.status !== "ok" ? "Not checked" : "Not configured", state: "warn" });
  }

  // TLS / certificate expiry from CT logs
  const days = num(ct.days_until_nearest_expiry);
  const expiryDate = formatDate(ct.nearest_active_expiry || ct.earliest_expiry);
  if (days !== null) {
    const state = days < 0 ? "bad" : days <= 14 ? "warn" : "good";
    checks.push({ label: "TLS expiry", value: (expiryDate ? expiryDate + " · " : "") + formatDays(days), state });
  } else if (expiryDate) {
    checks.push({ label: "TLS expiry", value: expiryDate, state: "muted" });
  } else {
    checks.push({ label: "TLS expiry", value: "Unavailable", state: "muted" });
  }

  // Extra quick facts
  const https = isObj(d.https) ? d.https : {};
  if (https.reachable === false) checks.push({ label: "HTTPS", value: "Unreachable", state: "bad" });
  else if (https.downgraded_to_http) checks.push({ label: "HTTPS", value: "Downgraded to HTTP", state: "bad" });
  const st = isObj(d.security_txt) ? d.security_txt : null;
  if (st) checks.push({ label: "security.txt", value: st.present ? (st.expired ? "Present · expired" : "Present") : "Not found", state: st.present ? (st.expired ? "warn" : "good") : "muted" });

  const findingsRaw = Array.isArray(d.findings) ? d.findings.filter(isObj) : [];
  const findings = findingsRaw
    .map((x) => ({
      severity: typeof x.severity === "string" && SEVERITY_ORDER[x.severity] !== undefined ? x.severity : "info",
      category: str(x.category) || "",
      message: str(x.message) || str(x.check) || "Finding",
      recommendation: str(x.recommendation) || "",
    }))
    .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);

  const summary = isObj(d.findings_summary) ? d.findings_summary : {};
  const counts = {};
  for (const sev of Object.keys(SEVERITY_ORDER)) counts[sev] = num(summary[sev]) ?? findings.filter((x) => x.severity === sev).length;

  const score = num(d.security_score);
  const grade = str(d.grade) || "—";
  return {
    ok: true,
    domain: str(d.domain),
    score: score === null ? null : Math.max(0, Math.min(100, Math.round(score))),
    grade,
    tone: gradeTone(grade),
    headersScore: num(d.headers_score),
    checks,
    findings,
    topFindings: findings.slice(0, 5),
    counts,
    ms: num(result.ms),
  };
}

/** Tech stack detection -> grouped view model. */
export function transformTech(result) {
  const f = failure(result, "Tech stack detection unavailable.");
  if (f) return f;
  const d = result.data;
  const list = Array.isArray(d.technologies) ? d.technologies.filter(isObj) : [];
  const confRank = { high: 0, medium: 1, low: 2 };
  const groupsMap = new Map();
  for (const t of list) {
    const name = str(t.name) || str(t.id);
    if (!name) continue;
    const cat = str(t.category) || "other";
    if (!groupsMap.has(cat)) groupsMap.set(cat, []);
    const conf = typeof t.confidence === "string" && confRank[t.confidence] !== undefined ? t.confidence : "medium";
    groupsMap.get(cat).push({ name, confidence: conf, version: str(t.version) });
  }
  const groups = [...groupsMap.entries()]
    .map(([key, items]) => ({
      key,
      label: categoryLabel(key),
      items: items.sort((a, b) => confRank[a.confidence] - confRank[b.confidence] || a.name.localeCompare(b.name)),
    }))
    .sort((a, b) => b.items.length - a.items.length || a.label.localeCompare(b.label));
  const count = num(d.technology_count) ?? list.length;
  return { ok: true, domain: str(d.domain), count, groups, categoryCount: groups.length, httpStatus: num(d.http_status), ms: num(result.ms) };
}

/** WHOIS (+ optional DNS) -> view model. */
export function transformWhois(result, dnsResult) {
  const f = failure(result, "WHOIS lookup unavailable.");
  if (f) {
    // WHOIS failed but DNS may still be useful.
    if (dnsResult && dnsResult.ok) {
      const dnsOnly = dnsSummary(dnsResult.data);
      if (dnsOnly) return { ok: true, partial: true, message: f.message, domain: str(dnsResult.data.domain), rows: [], nameservers: dnsOnly.nameservers, dns: dnsOnly, status: [] };
    }
    return f;
  }
  const d = result.data;
  const dates = isObj(d.dates) ? d.dates : {};
  const registrar = isObj(d.registrar) ? d.registrar : {};
  const rows = [];
  const registered = d.registered !== false;

  rows.push({ label: "Registrar", value: str(registrar.name) || (registered ? "Unknown" : "—") });
  const created = formatDate(dates.created_at);
  rows.push({ label: "Created", value: created || "Unknown" });
  const age = formatAge(dates.domain_age_days);
  rows.push({ label: "Domain age", value: age || "Unknown" });
  const expires = formatDate(dates.expires_at);
  const untilExpiry = num(dates.days_until_expiry);
  rows.push({
    label: "Expires",
    value: expires ? expires + (untilExpiry !== null ? " · " + formatDays(untilExpiry) : "") : "Unknown",
    state: untilExpiry === null ? "muted" : untilExpiry < 0 ? "bad" : untilExpiry <= 30 || dates.expiring_soon ? "warn" : "good",
  });
  const updated = formatDate(dates.updated_at);
  if (updated) rows.push({ label: "Updated", value: updated });
  if (typeof d.transfer_locked === "boolean") {
    rows.push({ label: "Transfer lock", value: d.transfer_locked ? "Locked" : "Not locked", state: d.transfer_locked ? "good" : "warn" });
  }
  const dnssec = isObj(d.dnssec) ? d.dnssec.delegation_signed : null;
  if (typeof dnssec === "boolean") rows.push({ label: "DNSSEC", value: dnssec ? "Signed" : "Unsigned", state: dnssec ? "good" : "muted" });
  if (str(d.source)) rows.push({ label: "Source", value: String(d.source).toUpperCase() + (d.rdap_supported === false ? " (fallback)" : "") });

  const nameservers = Array.isArray(d.nameservers) ? d.nameservers.filter((n) => typeof n === "string").map((n) => n.toLowerCase().replace(/\.$/, "")) : [];
  const status = Array.isArray(d.status) ? d.status.filter((s) => typeof s === "string") : [];
  const dns = dnsResult && dnsResult.ok && isObj(dnsResult.data) ? dnsSummary(dnsResult.data) : null;

  return {
    ok: true,
    registered,
    domain: str(d.domain),
    queriedHost: str(d.queried_host),
    rows,
    nameservers: nameservers.length ? nameservers : dns ? dns.nameservers : [],
    status,
    dns,
    dnsError: dnsResult && !dnsResult.ok ? dnsResult.message : null,
    ms: num(result.ms),
  };
}

function dnsSummary(d) {
  if (!isObj(d)) return null;
  const rec = isObj(d.records) ? d.records : {};
  const pick = (type, field) =>
    (Array.isArray(rec[type]) ? rec[type] : [])
      .map((r) => (isObj(r) ? str(r[field]) || str(r.data) : typeof r === "string" ? r : null))
      .filter(Boolean);
  const mx = (Array.isArray(rec.MX) ? rec.MX : [])
    .filter(isObj)
    .sort((a, b) => (num(a.priority) ?? 999) - (num(b.priority) ?? 999))
    .map((r) => str(r.exchange) || str(r.data))
    .filter(Boolean)
    .map((s) => s.replace(/\.$/, ""));
  return {
    nameservers: pick("NS", "target").map((s) => s.toLowerCase().replace(/\.$/, "")),
    a: pick("A", "address"),
    aaaa: pick("AAAA", "address"),
    mx,
    dnssec: typeof d.dnssec_ad === "boolean" ? d.dnssec_ad : null,
    recordCount: num(d.record_count),
  };
}

const HEX_RE = /^#(?:[0-9a-f]{3}|[0-9a-f]{4}|[0-9a-f]{6}|[0-9a-f]{8})$/i;

export function normalizeHex(v) {
  const s = str(v);
  if (!s || !HEX_RE.test(s)) return null;
  let h = s.toUpperCase();
  if (h.length === 4 || h.length === 5) h = "#" + [...h.slice(1)].map((c) => c + c).join("");
  return h;
}

/** Only allow https:, http: and raster/svg data: image URLs for <img src>. */
export function safeImageUrl(v) {
  const s = str(v);
  if (!s) return null;
  if (/^data:image\/(png|jpeg|jpg|gif|webp|svg\+xml|x-icon|vnd\.microsoft\.icon)[;,]/i.test(s)) return s;
  try {
    const u = new URL(s);
    if (u.protocol === "https:" || u.protocol === "http:") return u.href;
  } catch {
    return null;
  }
  return null;
}

/** Only allow http(s) links. */
export function safeLinkUrl(v) {
  const s = str(v);
  if (!s) return null;
  try {
    const u = new URL(s);
    if (u.protocol === "https:" || u.protocol === "http:") return u.href;
  } catch {
    return null;
  }
  return null;
}

export const SOCIAL_LABELS = Object.freeze({
  x: "X",
  twitter: "X",
  linkedin: "LinkedIn",
  github: "GitHub",
  youtube: "YouTube",
  instagram: "Instagram",
  facebook: "Facebook",
  tiktok: "TikTok",
  discord: "Discord",
  threads: "Threads",
  bluesky: "Bluesky",
});

/** Brand intelligence -> view model. */
export function transformBrand(result) {
  const f = failure(result, "Brand lookup unavailable.");
  if (f) return f;
  const d = result.data;
  const company = isObj(d.company) ? d.company : {};
  const colors = isObj(d.colors) ? d.colors : {};

  const swatches = [];
  const seen = new Set();
  const addColor = (hex, role) => {
    const h = normalizeHex(hex);
    if (!h || seen.has(h)) return;
    seen.add(h);
    swatches.push({ hex: h, role: role || "" });
  };
  addColor(colors.primary, "primary");
  addColor(colors.theme_color, "theme");
  addColor(colors.msapplication_tile_color, "tile");
  if (Array.isArray(colors.palette)) {
    for (const p of colors.palette) {
      if (isObj(p)) addColor(p.hex, str(p.role) || "");
      else addColor(p, "");
    }
  }

  const logos = [];
  const seenLogo = new Set();
  const addLogo = (url, meta = {}) => {
    const safe = safeImageUrl(url);
    if (!safe || seenLogo.has(safe)) return;
    seenLogo.add(safe);
    logos.push({ url: safe, format: str(meta.format) || "", type: str(meta.type) || "", width: num(meta.width), height: num(meta.height) });
  };
  addLogo(d.primary_logo_url, { type: "primary" });
  addLogo(d.primary_icon_url, { type: "icon" });
  if (Array.isArray(d.logos)) for (const l of d.logos) if (isObj(l)) addLogo(l.url, l);

  const socials = [];
  if (isObj(d.social_links)) {
    for (const [k, v] of Object.entries(d.social_links)) {
      const href = safeLinkUrl(v);
      if (!href) continue;
      socials.push({ key: k, label: SOCIAL_LABELS[k] || categoryLabel(k), url: href });
    }
  }

  const quality = isObj(d.quality) ? num(d.quality.completeness_score) : null;
  return {
    ok: true,
    domain: str(d.domain),
    name: str(company.name) || str(d.domain) || "",
    tagline: str(company.tagline) || "",
    description: str(company.description) || "",
    swatches: swatches.slice(0, 12),
    logos: logos.slice(0, 8),
    socials,
    completeness: quality,
    ms: num(result.ms),
  };
}
