import { test, describe, before } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { JSDOM } from "jsdom";

import { classifyTabUrl, parseManualDomain, validateDomain, isIpLiteral, isLocalOrPrivateHost } from "../src/lib/domain.js";
import { transformSecurity, transformTech, transformWhois, transformBrand, normalizeHex, safeImageUrl, safeLinkUrl, categoryLabel, formatAge, gradeTone } from "../src/lib/transform.js";
import { h, clear, replace } from "../src/lib/dom.js";
import { SOURCES, fetchSource, fetchAll, buildExport, webReportUrl, friendlyError, API_BASES } from "../src/lib/api.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const fixture = (name) => JSON.parse(readFileSync(join(root, "tests", "fixtures", name), "utf8"));
const ok = (name) => ({ ok: true, status: 200, data: fixture(name), ms: 12 });

/* ---------------- domain extraction / validation ---------------- */

describe("domain extraction from the active tab", () => {
  test("extracts hostname from https and http URLs", () => {
    assert.deepEqual(classifyTabUrl("https://stripe.com/payments?x=1#y"), { kind: "ok", domain: "stripe.com" });
    assert.deepEqual(classifyTabUrl("http://docs.github.com/en"), { kind: "ok", domain: "docs.github.com" });
    assert.deepEqual(classifyTabUrl("https://WWW.Example.COM:8443/"), { kind: "ok", domain: "www.example.com" });
  });

  test("converts internationalized domains to punycode", () => {
    const r = classifyTabUrl("https://bücher.de/");
    assert.equal(r.kind, "ok");
    assert.equal(r.domain, "xn--bcher-kva.de");
  });

  test("flags browser internal pages with a helpful message", () => {
    for (const u of ["about:blank", "about:addons", "chrome://newtab/", "moz-extension://abc/popup.html", "chrome-extension://abc/x.html", "file:///tmp/a.html", "view-source:https://stripe.com/"]) {
      const r = classifyTabUrl(u);
      assert.equal(r.kind, "unsupported", u);
      assert.match(r.message, /Enter any domain below/);
    }
  });

  test("flags localhost and private IPs", () => {
    for (const u of ["http://localhost:3000/", "http://127.0.0.1/", "http://192.168.1.10/admin", "http://10.0.0.5/", "http://172.16.4.4/", "http://[::1]:8080/", "http://printer.local/", "http://8.8.8.8/"]) {
      const r = classifyTabUrl(u);
      assert.equal(r.kind, "private", u);
      assert.match(r.message, /Enter a public domain below/);
    }
  });

  test("public IPs are treated as IP addresses, not domains", () => {
    assert.equal(isIpLiteral("8.8.8.8"), true);
    assert.equal(isIpLiteral("[2001:db8::1]"), true);
    assert.equal(isIpLiteral("stripe.com"), false);
    assert.equal(isLocalOrPrivateHost("example.com"), false);
  });

  test("handles missing or unreadable tab URLs", () => {
    assert.equal(classifyTabUrl(undefined).kind, "unavailable");
    assert.equal(classifyTabUrl("").kind, "unavailable");
    assert.equal(classifyTabUrl("http://").kind, "invalid");
  });
});

describe("manual domain input", () => {
  test("accepts bare domains, URLs and paths", () => {
    assert.deepEqual(parseManualDomain("stripe.com"), { ok: true, domain: "stripe.com" });
    assert.deepEqual(parseManualDomain("  https://www.bbc.co.uk/news "), { ok: true, domain: "bbc.co.uk" });
    assert.deepEqual(parseManualDomain("naver.co.kr/search?q=1"), { ok: true, domain: "naver.co.kr" });
    assert.deepEqual(parseManualDomain("STRIPE.COM."), { ok: true, domain: "stripe.com" });
    assert.deepEqual(parseManualDomain("<https://example.org>"), { ok: true, domain: "example.org" });
  });

  test("keeps www when it is part of the registrable name", () => {
    assert.deepEqual(parseManualDomain("www.com"), { ok: true, domain: "www.com" });
  });

  test("rejects invalid input with clear errors", () => {
    assert.equal(parseManualDomain("").code, "empty");
    assert.equal(parseManualDomain("exa mple.com").code, "space");
    assert.equal(parseManualDomain("foo").code, "no_suffix");
    assert.equal(parseManualDomain("javascript:alert(1)").ok, false);
    assert.equal(parseManualDomain("10.0.0.1").code, "ip");
    assert.equal(parseManualDomain("localhost").code, "private");
    assert.equal(parseManualDomain("https://user:pw@example.com").code, "credentials");
    assert.equal(parseManualDomain("-bad.com").code, "hyphen");
    assert.equal(parseManualDomain("a..com").code, "empty_label");
    assert.equal(parseManualDomain("example.123").ok, false);
    assert.equal(parseManualDomain("ex ample.com").ok, false);
  });

  test("validateDomain enforces length limits", () => {
    const long = "a".repeat(64) + ".com";
    assert.equal(validateDomain(long).code, "label_long");
    assert.equal(validateDomain("a".repeat(250) + ".com").code, "too_long");
  });
});

/* ---------------- transformers ---------------- */

describe("security transformer", () => {
  test("maps grade, score, checks and findings from a live fixture", () => {
    const m = transformSecurity(ok("security-stripe.json"));
    assert.equal(m.ok, true);
    assert.equal(m.grade, "A");
    assert.equal(m.score, 81);
    assert.equal(m.tone, "good");
    const labels = m.checks.map((c) => c.label);
    for (const l of ["HSTS", "CSP", "Cookies", "CAA", "TLS expiry"]) assert.ok(labels.includes(l), l);
    const hsts = m.checks.find((c) => c.label === "HSTS");
    assert.match(hsts.value, /preload/);
    assert.equal(hsts.state, "good");
    assert.ok(m.findings.length >= m.topFindings.length);
    assert.ok(m.topFindings.length <= 5);
  });

  test("sorts findings by severity", () => {
    const data = fixture("security-stripe.json");
    data.findings = [
      { severity: "info", message: "i" },
      { severity: "critical", message: "c" },
      { severity: "low", message: "l" },
      { severity: "high", message: "h" },
    ];
    const m = transformSecurity({ ok: true, data });
    assert.deepEqual(m.findings.map((f) => f.severity), ["critical", "high", "low", "info"]);
  });

  test("handles missing headers defensively", () => {
    const m = transformSecurity({ ok: true, data: { success: true, domain: "x.com", security_score: 140, grade: "F" } });
    assert.equal(m.score, 100);
    assert.equal(m.tone, "bad");
    assert.equal(m.checks.find((c) => c.label === "HSTS").value, "Missing");
    assert.equal(m.checks.find((c) => c.label === "CSP").state, "bad");
    assert.equal(m.checks.find((c) => c.label === "TLS expiry").value, "Unavailable");
  });

  test("propagates API errors", () => {
    const m = transformSecurity({ ok: false, message: "This domain does not resolve (NXDOMAIN).", code: "domain_not_found" });
    assert.equal(m.ok, false);
    assert.match(m.message, /NXDOMAIN/);
    assert.equal(transformSecurity(null).ok, false);
  });

  test("grade tones", () => {
    assert.equal(gradeTone("A+"), "good");
    assert.equal(gradeTone("B"), "ok");
    assert.equal(gradeTone("C"), "warn");
    assert.equal(gradeTone("D"), "bad");
    assert.equal(gradeTone(""), "muted");
  });
});

describe("tech stack transformer", () => {
  test("groups technologies by category with confidence", () => {
    const m = transformTech(ok("tech-stripe.json"));
    assert.equal(m.ok, true);
    assert.equal(m.count, 17);
    assert.ok(m.groups.length >= 5);
    const all = m.groups.flatMap((g) => g.items);
    assert.equal(all.length, 17);
    assert.ok(all.every((t) => ["high", "medium", "low"].includes(t.confidence)));
    assert.ok(m.groups.some((g) => g.label === "CDN & Hosting" && g.items.some((t) => t.name === "Cloudflare")));
  });

  test("category labels are human readable", () => {
    assert.equal(categoryLabel("cdn_hosting"), "CDN & Hosting");
    assert.equal(categoryLabel("some_new_cms_thing"), "Some New CMS Thing");
  });

  test("empty detection", () => {
    const m = transformTech({ ok: true, data: { success: true, technologies: [] } });
    assert.equal(m.count, 0);
    assert.deepEqual(m.groups, []);
  });
});

describe("WHOIS / DNS transformer", () => {
  test("maps registrar, age, expiry, lock and nameservers", () => {
    const m = transformWhois(ok("whois-stripe.json"), ok("dns-stripe.json"));
    assert.equal(m.ok, true);
    const row = (l) => m.rows.find((r) => r.label === l);
    assert.equal(row("Registrar").value, "SafeNames Ltd.");
    assert.match(row("Domain age").value, /^31 years/);
    assert.match(row("Expires").value, /2027-09-11 · in 259 days/);
    assert.equal(row("Transfer lock").value, "Locked");
    assert.equal(m.nameservers.length, 4);
    assert.ok(m.dns.mx.includes("aspmx.l.google.com"));
    assert.equal(m.dns.a.length, 2);
  });

  test("falls back to DNS-only when WHOIS fails", () => {
    const m = transformWhois({ ok: false, message: "RDAP unavailable" }, ok("dns-stripe.json"));
    assert.equal(m.ok, true);
    assert.equal(m.partial, true);
    assert.equal(m.nameservers.length, 4);
  });

  test("reports failure when both fail", () => {
    const m = transformWhois({ ok: false, message: "x" }, { ok: false, message: "y" });
    assert.equal(m.ok, false);
  });

  test("age formatting", () => {
    assert.equal(formatAge(10), "10 days");
    assert.equal(formatAge(70), "2 months");
    assert.equal(formatAge(400), "1 year, 1 month");
    assert.equal(formatAge(null), null);
  });
});

describe("brand transformer", () => {
  test("extracts colors, logos and social links", () => {
    const m = transformBrand(ok("brand-stripe.json"));
    assert.equal(m.ok, true);
    assert.equal(m.name, "Stripe");
    assert.equal(m.swatches[0].hex, "#665EFD");
    assert.ok(m.swatches.every((s) => /^#[0-9A-F]{6}([0-9A-F]{2})?$/.test(s.hex)));
    assert.equal(new Set(m.swatches.map((s) => s.hex)).size, m.swatches.length);
    assert.ok(m.logos.length > 0);
    assert.ok(m.socials.some((s) => s.label === "X" && s.url === "https://x.com/stripe"));
    assert.ok(m.socials.every((s) => /^https?:/.test(s.url)));
  });

  test("normalizes and validates hex colors", () => {
    assert.equal(normalizeHex("#abc"), "#AABBCC");
    assert.equal(normalizeHex("#635bff"), "#635BFF");
    assert.equal(normalizeHex("red"), null);
    assert.equal(normalizeHex("#12"), null);
    assert.equal(normalizeHex("url(javascript:alert(1))"), null);
  });

  test("rejects unsafe image and link URLs", () => {
    assert.equal(safeImageUrl("javascript:alert(1)"), null);
    assert.equal(safeImageUrl("data:text/html,<script>alert(1)</script>"), null);
    assert.equal(safeLinkUrl("javascript:alert(1)"), null);
    assert.equal(safeLinkUrl("data:text/html,x"), null);
    assert.ok(safeImageUrl("data:image/png;base64,iVBORw0KGgo="));
    assert.equal(safeLinkUrl("https://x.com/a"), "https://x.com/a");
  });
});

/* ---------------- API helpers ---------------- */

describe("API helpers", () => {
  test("sources point only at our four Workers hosts", () => {
    const hosts = new Set(Object.values(API_BASES));
    assert.equal(hosts.size, 4);
    for (const s of SOURCES) {
      const u = new URL(s.url("stripe.com"));
      assert.ok(hosts.has(u.origin), u.origin);
      assert.equal(u.protocol, "https:");
    }
    assert.equal(SOURCES.find((s) => s.key === "security").url("a b.com"), "https://web-security-audit-api.minjae-nova.workers.dev/v1/audit/a%20b.com");
  });

  test("web report link carries the domain", () => {
    assert.equal(webReportUrl("stripe.com"), "https://saas-audit-tools.minjae-nova.workers.dev/?domain=stripe.com");
  });

  test("fetchSource never throws and maps errors", async () => {
    const src = SOURCES[0];
    const good = await fetchSource(src, "stripe.com", { fetchImpl: async () => new Response(JSON.stringify({ success: true, grade: "A" }), { status: 200 }) });
    assert.equal(good.ok, true);
    assert.equal(good.data.grade, "A");
    const bad = await fetchSource(src, "nope.com", { fetchImpl: async () => new Response(JSON.stringify({ success: false, error: { code: "domain_not_found", message: "x" } }), { status: 404 }) });
    assert.equal(bad.ok, false);
    assert.match(bad.message, /NXDOMAIN/);
    const net = await fetchSource(src, "stripe.com", { fetchImpl: async () => { throw new TypeError("offline"); } });
    assert.equal(net.code, "network");
    const nonJson = await fetchSource(src, "stripe.com", { fetchImpl: async () => new Response("<html>", { status: 502 }) });
    assert.equal(nonJson.ok, false);
    assert.equal(nonJson.code, "server_error");
  });

  test("fetchSource sends no credentials", async () => {
    let seen;
    await fetchSource(SOURCES[1], "stripe.com", { fetchImpl: async (url, init) => { seen = init; return new Response("{}", { status: 200 }); } });
    assert.equal(seen.credentials, "omit");
    assert.equal(seen.method, "GET");
  });

  test("fetchAll runs all sources in parallel", async () => {
    let inFlight = 0;
    let max = 0;
    const results = await fetchAll("stripe.com", {
      fetchImpl: async () => {
        inFlight++;
        max = Math.max(max, inFlight);
        await new Promise((r) => setTimeout(r, 10));
        inFlight--;
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      },
    });
    assert.deepEqual(Object.keys(results).sort(), ["brand", "dns", "security", "tech", "whois"]);
    assert.equal(max, 5);
  });

  test("friendlyError maps known codes", () => {
    assert.equal(friendlyError(429, null).code, "rate_limited");
    assert.equal(friendlyError(400, { error: { code: "ssrf_blocked" } }).code, "ssrf_blocked");
  });

  test("buildExport includes every source", () => {
    const out = buildExport("stripe.com", { security: { ok: true, data: { a: 1 } }, tech: { ok: false, code: "network", message: "n", status: 0 } }, new Date("2026-12-26T00:00:00Z"));
    assert.equal(out.domain, "stripe.com");
    assert.deepEqual(out.security, { a: 1 });
    assert.equal(out.tech.success, false);
    assert.equal(out.brand, null);
    assert.equal(out.inspected_at, "2026-12-26T00:00:00.000Z");
  });
});

/* ---------------- safe DOM helpers ---------------- */

describe("safe DOM helpers", () => {
  let doc;
  before(() => {
    doc = new JSDOM("<!doctype html><body></body>").window.document;
  });

  test("text is inserted as text, never parsed as HTML", () => {
    const evil = '<img src=x onerror="alert(1)"><script>alert(2)</script>';
    const node = h(doc, "div", { text: evil });
    assert.equal(node.textContent, evil);
    assert.equal(node.querySelector("img"), null);
    assert.equal(node.querySelector("script"), null);
    const parent = h(doc, "p", {}, [evil, 42]);
    assert.equal(parent.childNodes.length, 2);
    assert.equal(parent.querySelector("script"), null);
  });

  test("blocks unsafe href/src and event-handler attributes", () => {
    const a = h(doc, "a", { attrs: { href: "javascript:alert(1)" } });
    assert.equal(a.hasAttribute("href"), false);
    const b = h(doc, "a", { attrs: { href: "https://example.com/" } });
    assert.equal(b.getAttribute("href"), "https://example.com/");
    const img = h(doc, "img", { attrs: { src: "javascript:alert(1)" } });
    assert.equal(img.hasAttribute("src"), false);
    const img2 = h(doc, "img", { attrs: { src: "data:image/svg+xml;base64,PHN2Zz4=" } });
    assert.equal(img2.getAttribute("src"), "data:image/svg+xml;base64,PHN2Zz4=");
    const d = h(doc, "div", { attrs: { onclick: "alert(1)", onerror: "alert(1)", style: "x" } });
    assert.equal(d.hasAttribute("onclick"), false);
    assert.equal(d.hasAttribute("style"), false);
  });

  test("supports class, dataset, listeners, styles and nested children", () => {
    let clicked = 0;
    const btn = h(doc, "button", { class: "x", dataset: { tab: "security" }, on: { click: () => clicked++ }, style: { backgroundColor: "#665EFD" } }, [h(doc, "span", { text: "Go" }), ["a", "b"]]);
    btn.click();
    assert.equal(clicked, 1);
    assert.equal(btn.getAttribute("class"), "x");
    assert.equal(btn.getAttribute("data-tab"), "security");
    assert.equal(btn.style.backgroundColor, "rgb(102, 94, 253)");
    assert.equal(btn.textContent, "Goab");
  });

  test("clear and replace remove children", () => {
    const box = h(doc, "div", {}, ["a", h(doc, "b", { text: "c" })]);
    clear(box);
    assert.equal(box.childNodes.length, 0);
    replace(box, [h(doc, "i", { text: "z" })]);
    assert.equal(box.textContent, "z");
  });
});

/* ---------------- manifest & AMO compliance ---------------- */

describe("manifest and Mozilla AMO compliance", () => {
  const manifest = JSON.parse(readFileSync(join(root, "src", "manifest.json"), "utf8"));

  test("is Manifest V3 with the expected identity", () => {
    assert.equal(manifest.manifest_version, 3);
    assert.equal(manifest.version, "1.0.0");
    assert.equal(manifest.name, "Site Intel & Security Inspector");
    assert.equal(manifest.action.default_popup, "popup.html");
  });

  test("requests only activeTab plus the four Workers hosts", () => {
    assert.deepEqual(manifest.permissions, ["activeTab"]);
    assert.deepEqual([...manifest.host_permissions].sort(), [
      "https://brand-intel-api.minjae-nova.workers.dev/*",
      "https://domain-rdap-whois-api.minjae-nova.workers.dev/*",
      "https://tech-stack-detector-api.minjae-nova.workers.dev/*",
      "https://web-security-audit-api.minjae-nova.workers.dev/*",
    ]);
    assert.equal(manifest.optional_permissions, undefined);
    assert.equal(manifest.content_scripts, undefined);
    assert.equal(manifest.background, undefined);
  });

  test("declares Firefox gecko settings and no data collection", () => {
    const g = manifest.browser_specific_settings.gecko;
    assert.equal(g.id, "site-intel-inspector@minjaenova.dev");
    assert.match(g.strict_min_version, /^\d+\.0$/);
    assert.deepEqual(g.data_collection_permissions, { required: ["none"] });
  });

  test("CSP forbids inline and remote scripts", () => {
    const csp = manifest.content_security_policy.extension_pages;
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /object-src 'none'/);
    assert.doesNotMatch(csp, /unsafe-eval|unsafe-inline/);
  });

  test("icons exist at 16, 48 and 128 px", () => {
    for (const s of [16, 48, 128]) {
      const p = join(root, "src", manifest.icons[String(s)]);
      assert.ok(existsSync(p), p);
      const buf = readFileSync(p);
      assert.equal(buf.readUInt32BE(16), s);
      assert.equal(buf.readUInt32BE(20), s);
      assert.equal(buf[25], 6, "PNG must be RGBA (transparent background)");
    }
  });

  const runtimeFiles = [];
  const walk = (dir, prefix = "") => {
    for (const n of readdirSync(dir, { withFileTypes: true })) {
      if (n.isDirectory()) walk(join(dir, n.name), prefix + n.name + "/");
      else runtimeFiles.push(prefix + n.name);
    }
  };
  walk(join(root, "src"));

  test("popup.html has no inline scripts, inline handlers or inline styles", () => {
    const html = readFileSync(join(root, "src", "popup.html"), "utf8");
    for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
      assert.match(m[1], /\bsrc=/, "script tags must load external files");
      assert.equal(m[2].trim(), "", "no inline script content");
    }
    assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
    assert.doesNotMatch(html, /\sstyle\s*=/i);
    assert.doesNotMatch(html, /<style\b/i);
    assert.doesNotMatch(html, /javascript:/i);
  });

  test("no eval, Function constructor, innerHTML or remote code in runtime JS", () => {
    const js = runtimeFiles.filter((f) => f.endsWith(".js"));
    assert.ok(js.length >= 5);
    for (const f of js) {
      const code = readFileSync(join(root, "src", f), "utf8");
      assert.doesNotMatch(code, /\beval\s*\(/, f);
      assert.doesNotMatch(code, /new\s+Function\b/, f);
      assert.doesNotMatch(code, /\.(innerHTML|outerHTML)\s*=/, f);
      assert.doesNotMatch(code, /insertAdjacentHTML|document\.write|setTimeout\(\s*["'`]|setInterval\(\s*["'`]/, f);
      assert.doesNotMatch(code, /importScripts/, f);
      for (const m of code.matchAll(/https?:\/\/[^\s"'`)]+/g)) {
        const host = new URL(m[0]).host;
        assert.ok(
          ["web-security-audit-api.minjae-nova.workers.dev", "tech-stack-detector-api.minjae-nova.workers.dev", "domain-rdap-whois-api.minjae-nova.workers.dev", "brand-intel-api.minjae-nova.workers.dev", "saas-audit-tools.minjae-nova.workers.dev", "rapidapi.com"].includes(host),
          f + " references unexpected host " + host,
        );
      }
    }
  });

  test("no remote scripts or stylesheets referenced by HTML/CSS", () => {
    const html = readFileSync(join(root, "src", "popup.html"), "utf8");
    assert.doesNotMatch(html, /<(script|link)[^>]+(src|href)=["']https?:/i);
    const css = readFileSync(join(root, "src", "popup.css"), "utf8");
    assert.doesNotMatch(css, /@import|url\(\s*["']?https?:/i);
  });
});
