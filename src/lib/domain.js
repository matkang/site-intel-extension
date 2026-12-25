/**
 * Domain extraction and validation helpers.
 * Pure functions (no DOM, no extension APIs) so they run in unit tests.
 */

const BLOCKED_SUFFIXES = [".localhost", ".local", ".internal", ".lan", ".home", ".corp", ".intranet", ".localdomain", ".test", ".invalid", ".example", ".onion", ".arpa"];
const BLOCKED_HOSTS = new Set(["localhost", "localhost.localdomain", "broadcasthost", "ip6-localhost", "ip6-loopback"]);

const SCHEME_MESSAGES = {
  "about:": "This is a browser page, so there is no website to inspect.",
  "chrome:": "This is a browser page, so there is no website to inspect.",
  "chrome-extension:": "This is an extension page, so there is no website to inspect.",
  "moz-extension:": "This is an extension page, so there is no website to inspect.",
  "edge:": "This is a browser page, so there is no website to inspect.",
  "brave:": "This is a browser page, so there is no website to inspect.",
  "view-source:": "View-source pages cannot be inspected directly.",
  "file:": "Local files have no public domain to inspect.",
  "data:": "This page has no public domain to inspect.",
  "blob:": "This page has no public domain to inspect.",
  "javascript:": "This page has no public domain to inspect.",
  "ftp:": "Only http and https websites can be inspected.",
};

/** True for IPv4 / IPv6 literals (including bracketed IPv6). */
export function isIpLiteral(host) {
  const h = String(host || "").replace(/^\[|\]$/g, "");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return true;
  if (h.includes(":") && /^[0-9a-f:.]+$/i.test(h)) return true;
  return false;
}

function isPrivateIpv4(h) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 169 && b === 254) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

/** True for localhost, private, loopback, link-local and reserved hosts. */
export function isLocalOrPrivateHost(host) {
  const h = String(host || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!h) return true;
  if (BLOCKED_HOSTS.has(h)) return true;
  if (BLOCKED_SUFFIXES.some((s) => h.endsWith(s))) return true;
  if (isPrivateIpv4(h)) return true;
  if (h.includes(":")) {
    if (h === "::1" || h === "::") return true;
    if (/^f[cd][0-9a-f]{2}:/i.test(h)) return true; // unique local
    if (/^fe[89ab][0-9a-f]:/i.test(h)) return true; // link local
    if (/^::ffff:/i.test(h)) {
      const v4 = h.slice(7);
      if (isPrivateIpv4(v4)) return true;
    }
  }
  return false;
}

/**
 * Validate and normalize a hostname.
 * Returns { ok: true, domain } or { ok: false, code, message }.
 */
export function validateDomain(input) {
  let host = String(input ?? "").trim().toLowerCase();
  if (!host) return { ok: false, code: "empty", message: "Enter a domain, for example stripe.com." };
  host = host.replace(/\.$/, "");
  if (isIpLiteral(host)) {
    return { ok: false, code: "ip", message: "IP addresses cannot be inspected. Enter a domain name such as stripe.com." };
  }
  if (isLocalOrPrivateHost(host)) {
    return { ok: false, code: "private", message: "Local and private hosts cannot be inspected. Enter a public domain such as stripe.com." };
  }
  if (host.length > 253) return { ok: false, code: "too_long", message: "That domain is too long." };
  if (!/^[a-z0-9.-]+$/.test(host)) {
    return { ok: false, code: "chars", message: "Domains may only contain letters, digits, hyphens and dots." };
  }
  const labels = host.split(".");
  if (labels.length < 2) {
    return { ok: false, code: "no_suffix", message: "Enter a full domain including its suffix, for example stripe.com." };
  }
  for (const label of labels) {
    if (!label) return { ok: false, code: "empty_label", message: "That domain has an empty part between dots." };
    if (label.length > 63) return { ok: false, code: "label_long", message: "A part of that domain is longer than 63 characters." };
    if (label.startsWith("-") || label.endsWith("-")) {
      return { ok: false, code: "hyphen", message: "Domain parts cannot start or end with a hyphen." };
    }
  }
  const tld = labels[labels.length - 1];
  if (!/^([a-z]{2,63}|xn--[a-z0-9-]{2,59})$/.test(tld)) {
    return { ok: false, code: "tld", message: "The domain suffix looks invalid." };
  }
  return { ok: true, domain: host };
}

function parseUrlLike(raw) {
  let s = String(raw ?? "").trim();
  if (!s) return null;
  // Strip surrounding quotes or angle brackets people paste along with URLs.
  s = s.replace(/^[<"']+|[>"']+$/g, "");
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(s) && !/^[^:/]+:\d+(\/|$)/.test(s)) {
      // Something like "mailto:x" or "about:blank" — keep as is so the scheme check catches it.
    } else {
      s = "https://" + s;
    }
  }
  try {
    return new URL(s);
  } catch {
    return null;
  }
}

/**
 * Classify the active tab URL.
 * Returns { kind: "ok", domain } or { kind: "unsupported" | "private" | "invalid" | "unavailable", message, host? }.
 */
export function classifyTabUrl(tabUrl) {
  if (!tabUrl || typeof tabUrl !== "string") {
    return { kind: "unavailable", message: "The current tab address is not available. Enter a domain below to inspect it." };
  }
  let url;
  try {
    url = new URL(tabUrl);
  } catch {
    return { kind: "invalid", message: "The current tab address could not be read. Enter a domain below to inspect it." };
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    const message = SCHEME_MESSAGES[url.protocol] || "This page is not a website, so there is nothing to inspect.";
    return { kind: "unsupported", message: message + " Enter any domain below to inspect it." };
  }
  const host = url.hostname.toLowerCase();
  if (isLocalOrPrivateHost(host) || isIpLiteral(host)) {
    return {
      kind: "private",
      host,
      message: (isIpLiteral(host) ? "This tab points to an IP address" : "This tab is a local or private host") + " (" + host + "). Enter a public domain below to inspect it.",
    };
  }
  const v = validateDomain(host);
  if (!v.ok) return { kind: "invalid", host, message: v.message + " Enter a domain below to inspect it." };
  return { kind: "ok", domain: v.domain };
}

/**
 * Parse manual user input: a bare domain, a URL, or a domain with a path.
 * Returns { ok: true, domain } or { ok: false, code, message }.
 */
export function parseManualDomain(input) {
  const raw = String(input ?? "").trim();
  if (!raw) return { ok: false, code: "empty", message: "Enter a domain, for example stripe.com." };
  if (/\s/.test(raw)) return { ok: false, code: "space", message: "Domains cannot contain spaces." };
  const url = parseUrlLike(raw);
  if (!url) return { ok: false, code: "parse", message: "That does not look like a domain or URL." };
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { ok: false, code: "scheme", message: "Only website domains (http or https) can be inspected." };
  }
  if (url.username || url.password) {
    return { ok: false, code: "credentials", message: "Remove the username or password from the address." };
  }
  let host = url.hostname.toLowerCase();
  // Convert internationalized names to punycode via URL parsing (already done by URL).
  if (host.startsWith("www.") && host.split(".").length > 2) host = host.slice(4);
  return validateDomain(host);
}
