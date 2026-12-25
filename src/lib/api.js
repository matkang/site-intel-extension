/**
 * API endpoints and fetch helpers. Only the inspected domain is sent,
 * as a path segment, to our read-only Cloudflare Workers APIs.
 */

export const API_BASES = Object.freeze({
  security: "https://web-security-audit-api.minjae-nova.workers.dev",
  tech: "https://tech-stack-detector-api.minjae-nova.workers.dev",
  whois: "https://domain-rdap-whois-api.minjae-nova.workers.dev",
  brand: "https://brand-intel-api.minjae-nova.workers.dev",
});

export const WEB_REPORT_BASE = "https://saas-audit-tools.minjae-nova.workers.dev/";
export const RAPIDAPI_PROVIDER = "https://rapidapi.com/user/minjaenova";

export const SOURCES = Object.freeze([
  { key: "security", label: "Security", url: (d) => API_BASES.security + "/v1/audit/" + encodeURIComponent(d) },
  { key: "tech", label: "Tech stack", url: (d) => API_BASES.tech + "/v1/detect/" + encodeURIComponent(d) },
  { key: "whois", label: "WHOIS", url: (d) => API_BASES.whois + "/v1/whois/" + encodeURIComponent(d) },
  { key: "dns", label: "DNS", url: (d) => API_BASES.whois + "/v1/dns/" + encodeURIComponent(d) },
  { key: "brand", label: "Brand", url: (d) => API_BASES.brand + "/v1/brand/" + encodeURIComponent(d) },
]);

export function webReportUrl(domain) {
  return WEB_REPORT_BASE + "?domain=" + encodeURIComponent(domain);
}

const ERROR_MESSAGES = {
  invalid_domain: "This domain could not be inspected because it is not a valid public domain.",
  domain_not_found: "This domain does not resolve (NXDOMAIN).",
  ssrf_blocked: "Local, private and reserved hosts cannot be inspected.",
  rate_limited: "The API is rate limited right now. Please try again in a minute.",
  upstream_timeout: "The upstream lookup timed out. Try again.",
  fetch_failed: "The website could not be reached by the inspection service.",
};

export function friendlyError(status, body) {
  const code = body && body.error && typeof body.error.code === "string" ? body.error.code : "";
  if (code && ERROR_MESSAGES[code]) return { code, message: ERROR_MESSAGES[code] };
  if (body && body.error && typeof body.error.message === "string" && body.error.message.length < 200) {
    return { code: code || "api_error", message: body.error.message };
  }
  if (status === 429) return { code: "rate_limited", message: ERROR_MESSAGES.rate_limited };
  if (status >= 500) return { code: "server_error", message: "The inspection service returned an error (" + status + ")." };
  return { code: code || "http_" + status, message: "Request failed (HTTP " + status + ")." };
}

/**
 * Fetch one source. Never throws: resolves to
 * { key, ok: true, status, data, ms } or { key, ok: false, status, code, message, data?, ms }.
 */
export async function fetchSource(source, domain, options = {}) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? 25000;
  const started = Date.now();
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    const res = await fetchImpl(source.url(domain), {
      method: "GET",
      headers: { Accept: "application/json" },
      credentials: "omit",
      cache: "no-store",
      redirect: "follow",
      signal: controller ? controller.signal : undefined,
    });
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    const ms = Date.now() - started;
    if (res.ok && data && data.success !== false) {
      return { key: source.key, ok: true, status: res.status, data, ms };
    }
    const err = friendlyError(res.status, data);
    return { key: source.key, ok: false, status: res.status, code: err.code, message: err.message, data, ms };
  } catch (e) {
    const ms = Date.now() - started;
    const aborted = e && (e.name === "AbortError" || e.name === "TimeoutError");
    return {
      key: source.key,
      ok: false,
      status: 0,
      code: aborted ? "timeout" : "network",
      message: aborted ? "The request timed out after " + Math.round(timeoutMs / 1000) + " s." : "Network error. Check your connection and try again.",
      ms,
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/** Fetch all sources in parallel; resolves to a map keyed by source key. */
export async function fetchAll(domain, options = {}) {
  const results = await Promise.all(SOURCES.map((s) => fetchSource(s, domain, options)));
  const map = {};
  for (const r of results) map[r.key] = r;
  return map;
}

/** Build the export object used by "Copy JSON". */
export function buildExport(domain, results, inspectedAt = new Date()) {
  const out = { extension: "Site Intel & Security Inspector", version: "1.0.0", domain, inspected_at: inspectedAt.toISOString() };
  for (const s of SOURCES) {
    const r = results ? results[s.key] : null;
    if (!r) out[s.key] = null;
    else if (r.ok) out[s.key] = r.data;
    else out[s.key] = { success: false, error: { code: r.code, message: r.message }, status: r.status };
  }
  return out;
}
