/**
 * Popup controller for Site Intel & Security Inspector.
 * All DOM is built with safe helpers (textContent / createElement only).
 */
import { classifyTabUrl, parseManualDomain } from "./lib/domain.js";
import { fetchAll, buildExport, webReportUrl, RAPIDAPI_PROVIDER } from "./lib/api.js";
import { transformSecurity, transformTech, transformWhois, transformBrand } from "./lib/transform.js";
import { h, replace, stateClass } from "./lib/dom.js";

const ext = globalThis.browser ?? globalThis.chrome;
const doc = document;

const TABS = ["security", "tech", "whois", "brand"];
const TAB_LABELS = { security: "Security audit", tech: "Tech stack detection", whois: "WHOIS / DNS lookup", brand: "Brand lookup" };

const state = {
  domain: null,
  activeTab: "security",
  loading: false,
  results: null,
  models: {},
  requestId: 0,
};

const $ = (id) => doc.getElementById(id);
const els = {
  targetDomain: $("target-domain"),
  target: $("target"),
  refresh: $("refresh"),
  form: $("lookup"),
  input: $("domain-input"),
  notice: $("notice"),
  panel: $("panel"),
  copyJson: $("copy-json"),
  fullReport: $("full-report"),
  apiKey: $("api-key"),
  toast: $("toast"),
  tabs: TABS.map((t) => $("tab-" + t)),
};

/* ---------- small UI helpers ---------- */

let toastTimer = null;
function toast(message) {
  els.toast.textContent = message;
  els.toast.hidden = false;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    els.toast.hidden = true;
  }, 1600);
}

async function copyText(text) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through to legacy path */
  }
  try {
    const ta = h(doc, "textarea", { attrs: { "aria-hidden": "true" } });
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    doc.body.appendChild(ta);
    ta.select();
    const ok = doc.execCommand("copy");
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

function showNotice(message, isError = false) {
  if (!message) {
    els.notice.hidden = true;
    els.notice.textContent = "";
    return;
  }
  els.notice.hidden = false;
  els.notice.textContent = message;
  els.notice.className = isError ? "notice error" : "notice";
}

function setTarget(domain) {
  els.targetDomain.textContent = domain || "—";
  els.target.title = domain || "";
}

function skeleton(label) {
  return h(doc, "div", { class: "skeleton", attrs: { "aria-busy": "true", "aria-live": "polite" } }, [
    h(doc, "div", { class: "loading-label", text: "Loading " + label + "…" }),
    h(doc, "div", { class: "sk sk-hero" }),
    h(doc, "div", { class: "sk sk-title" }),
    h(doc, "div", { class: "sk sk-row" }),
    h(doc, "div", { class: "sk sk-row" }),
    h(doc, "div", { class: "sk sk-row" }),
    h(doc, "div", { class: "sk sk-row" }),
  ]);
}

function emptyState(title, message, isError = false) {
  return h(doc, "div", { class: isError ? "empty error" : "empty" }, [h(doc, "strong", { text: title }), message || ""]);
}

function pill(text, tone) {
  return h(doc, "span", { class: "pill " + (tone || ""), text });
}

function rowsBlock(rows) {
  return h(
    doc,
    "div",
    { class: "rows" },
    rows.map((r) =>
      h(doc, "div", { class: "row" }, [
        h(doc, "div", { class: "row-label", text: r.label }),
        h(doc, "div", { class: "row-value" }, [r.state ? h(doc, "span", { class: "dot " + stateClass(r.state), attrs: { "aria-hidden": "true" } }) : null, h(doc, "span", { text: r.value })]),
      ]),
    ),
  );
}

function monoList(items) {
  return h(doc, "ul", { class: "mono-list" }, items.map((i) => h(doc, "li", { text: i })));
}

function sectionTitle(text) {
  return h(doc, "div", { class: "section-title", text });
}

/* ---------- renderers ---------- */

function renderSecurity(m) {
  if (!m.ok) return emptyState("Security audit unavailable", m.message, true);
  const score = m.score;
  const meterFill = h(doc, "span", { class: m.tone });
  meterFill.style.width = (score ?? 0) + "%";
  const sevPills = ["critical", "high", "medium", "low", "info"]
    .filter((s) => m.counts[s] > 0)
    .map((s) => pill(m.counts[s] + " " + s, s));
  const hero = h(doc, "div", { class: "hero" }, [
    h(doc, "div", { class: "grade " + m.tone, text: m.grade, attrs: { "aria-label": "Security grade " + m.grade } }),
    h(doc, "div", { class: "hero-meta" }, [
      h(doc, "div", { class: "score-line" }, [
        h(doc, "span", { class: "score", text: score === null ? "—" : String(score) }),
        h(doc, "span", { class: "score-max", text: "/ 100 security score" }),
      ]),
      h(doc, "div", { class: "meter", attrs: { role: "meter", "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(score ?? 0) } }, [meterFill]),
      h(doc, "div", { class: "sev-counts" }, sevPills.length ? sevPills : [pill("no findings", "good")]),
    ]),
  ]);

  const out = [hero, sectionTitle("Posture summary"), rowsBlock(m.checks)];
  out.push(sectionTitle(m.findings.length > 5 ? "Top findings (" + m.findings.length + " total)" : "Findings"));
  if (!m.findings.length) {
    out.push(emptyState("No findings", "No security issues were reported for this domain."));
  } else {
    out.push(
      h(
        doc,
        "div",
        { class: "findings" },
        m.topFindings.map((f) =>
          h(doc, "div", { class: "finding " + f.severity }, [
            h(doc, "div", { class: "finding-head" }, [pill(f.severity, f.severity), f.category ? h(doc, "span", { class: "finding-cat", text: f.category }) : null]),
            h(doc, "div", { class: "finding-msg", text: f.message }),
            f.recommendation ? h(doc, "div", { class: "finding-rec", text: "Fix: " + f.recommendation }) : null,
          ]),
        ),
      ),
    );
  }
  return out;
}

function renderTech(m) {
  if (!m.ok) return emptyState("Tech stack unavailable", m.message, true);
  if (!m.count || !m.groups.length) return emptyState("No technologies detected", "No known technology signatures were found on this site.");
  const out = [
    h(doc, "div", { class: "tech-summary" }, [
      h(doc, "span", { class: "tech-count", text: String(m.count) }),
      h(doc, "span", { class: "score-max", text: (m.count === 1 ? "technology" : "technologies") + " in " + m.categoryCount + (m.categoryCount === 1 ? " category" : " categories") }),
    ]),
  ];
  for (const g of m.groups) {
    out.push(
      h(doc, "div", { class: "tech-group" }, [
        h(doc, "div", { class: "tech-group-title" }, [h(doc, "span", { text: g.label }), h(doc, "span", { text: String(g.items.length) })]),
        h(
          doc,
          "div",
          { class: "chips" },
          g.items.map((t) =>
            h(doc, "span", { class: "chip", attrs: { title: t.name + " · confidence " + t.confidence } }, [
              h(doc, "span", { text: t.name }),
              t.version ? h(doc, "span", { class: "ver", text: t.version }) : null,
              h(doc, "span", { class: "conf " + t.confidence, text: t.confidence }),
            ]),
          ),
        ),
      ]),
    );
  }
  return out;
}

function renderWhois(m) {
  if (!m.ok) return emptyState("WHOIS lookup unavailable", m.message, true);
  const out = [];
  if (m.partial) out.push(h(doc, "p", { class: "loading-label", text: "WHOIS unavailable: " + m.message + " Showing DNS data only." }));
  if (m.registered === false) out.push(emptyState("Domain not registered", "No registration record was found for " + (m.domain || "this domain") + "."));
  if (m.queriedHost && m.domain && m.queriedHost !== m.domain) {
    out.push(h(doc, "p", { class: "loading-label", text: "Registration data for " + m.domain + " (registrable domain of " + m.queriedHost + ")" }));
  }
  if (m.rows.length) {
    out.push(sectionTitle("Registration"));
    out.push(rowsBlock(m.rows));
  }
  out.push(sectionTitle("Nameservers"));
  out.push(m.nameservers.length ? monoList(m.nameservers) : emptyState("No nameservers", "No nameserver records were returned."));
  if (m.dns) {
    const dnsRows = [];
    if (m.dns.a.length) dnsRows.push({ label: "A", value: m.dns.a.slice(0, 4).join(", ") });
    if (m.dns.aaaa.length) dnsRows.push({ label: "AAAA", value: m.dns.aaaa.slice(0, 3).join(", ") });
    if (m.dns.mx.length) dnsRows.push({ label: "MX", value: m.dns.mx.slice(0, 3).join(", ") });
    if (m.dns.dnssec !== null) dnsRows.push({ label: "DNSSEC", value: m.dns.dnssec ? "Validated (AD)" : "Not validated", state: m.dns.dnssec ? "good" : "muted" });
    if (dnsRows.length) {
      out.push(sectionTitle("DNS records"));
      out.push(rowsBlock(dnsRows));
    }
  } else if (m.dnsError) {
    out.push(sectionTitle("DNS records"));
    out.push(emptyState("DNS lookup unavailable", m.dnsError, true));
  }
  if (m.status.length) {
    out.push(sectionTitle("Domain status"));
    out.push(h(doc, "div", { class: "status-list" }, m.status.map((s) => pill(s))));
  }
  return out;
}

function renderBrand(m) {
  if (!m.ok) return emptyState("Brand lookup unavailable", m.message, true);
  const out = [];
  const firstLogo = m.logos[0];
  const logoImg = firstLogo
    ? h(doc, "img", { class: "brand-logo", attrs: { src: firstLogo.url, alt: "", loading: "lazy", referrerpolicy: "no-referrer" } })
    : null;
  if (logoImg) logoImg.addEventListener("error", () => logoImg.remove());
  out.push(
    h(doc, "div", { class: "brand-head" }, [
      logoImg,
      h(doc, "div", {}, [
        h(doc, "div", { class: "brand-name-lg", text: m.name || m.domain || "Unknown brand" }),
        m.tagline ? h(doc, "div", { class: "brand-tagline", text: m.tagline }) : null,
        m.completeness !== null ? h(doc, "div", { class: "brand-tagline", text: "Profile completeness " + m.completeness + "/100" }) : null,
      ]),
    ]),
  );

  out.push(sectionTitle("Brand colors" + (m.swatches.length ? " · click to copy" : "")));
  if (!m.swatches.length) {
    out.push(emptyState("No colors found", "No brand colors were detected on this site."));
  } else {
    out.push(
      h(
        doc,
        "div",
        { class: "swatches" },
        m.swatches.map((s) => {
          const color = h(doc, "span", { class: "swatch-color", attrs: { "aria-hidden": "true" } });
          color.style.backgroundColor = s.hex;
          return h(
            doc,
            "button",
            {
              class: "swatch",
              attrs: { type: "button", title: "Copy " + s.hex },
              on: {
                click: async () => {
                  const ok = await copyText(s.hex);
                  toast(ok ? "Copied " + s.hex : "Copy failed");
                },
              },
            },
            [color, h(doc, "span", { class: "swatch-hex", text: s.hex }), h(doc, "span", { class: "swatch-role", text: s.role })],
          );
        }),
      ),
    );
  }

  out.push(sectionTitle("Logos"));
  if (!m.logos.length) {
    out.push(emptyState("No logos found", "No logo or icon assets were detected."));
  } else {
    out.push(
      h(
        doc,
        "div",
        { class: "logos" },
        m.logos.map((l) => {
          const img = h(doc, "img", { attrs: { src: l.url, alt: (m.name || "Brand") + " logo", loading: "lazy", referrerpolicy: "no-referrer" } });
          const meta = [l.format, l.width && l.height ? l.width + "×" + l.height : ""].filter(Boolean).join(" · ");
          const isRemote = /^https?:/i.test(l.url);
          const tile = h(doc, isRemote ? "a" : "div", {
            class: "logo-tile",
            attrs: isRemote ? { href: l.url, target: "_blank", rel: "noopener noreferrer", title: "Open logo" } : { title: "Inline logo" },
          }, [img, meta ? h(doc, "span", { class: "logo-meta", text: meta }) : null]);
          img.addEventListener("error", () => tile.remove());
          return tile;
        }),
      ),
    );
  }

  out.push(sectionTitle("Social links"));
  if (!m.socials.length) {
    out.push(emptyState("No social links", "No social profiles were linked from this site."));
  } else {
    out.push(
      h(
        doc,
        "div",
        { class: "socials" },
        m.socials.map((s) => h(doc, "a", { class: "social", attrs: { href: s.url, target: "_blank", rel: "noopener noreferrer", title: s.url }, text: s.label })),
      ),
    );
  }
  return out;
}

const RENDERERS = { security: renderSecurity, tech: renderTech, whois: renderWhois, brand: renderBrand };

/* ---------- tab state ---------- */

function setTabBadge(tab, text, tone) {
  const btn = $("tab-" + tab);
  const old = btn.querySelector(".tab-badge");
  if (old) old.remove();
  if (text) btn.appendChild(h(doc, "span", { class: "tab-badge " + (tone || ""), text }));
}

function updateBadges() {
  const m = state.models;
  if (m.security && m.security.ok) setTabBadge("security", m.security.grade, m.security.tone);
  else setTabBadge("security", m.security ? "!" : "", "bad");
  if (m.tech && m.tech.ok) setTabBadge("tech", String(m.tech.count));
  else setTabBadge("tech", m.tech ? "!" : "", "bad");
  setTabBadge("whois", m.whois && !m.whois.ok ? "!" : "", "bad");
  setTabBadge("brand", m.brand && !m.brand.ok ? "!" : "", "bad");
}

function renderPanel() {
  const tab = state.activeTab;
  els.panel.setAttribute("aria-labelledby", "tab-" + tab);
  if (!state.domain) {
    replace(els.panel, emptyState("No domain selected", "Open a website and click the toolbar icon, or enter any domain above to inspect it."));
    return;
  }
  if (state.loading || !state.results) {
    replace(els.panel, skeleton(TAB_LABELS[tab]));
    return;
  }
  const model = state.models[tab];
  const view = model ? RENDERERS[tab](model) : emptyState("No data", "Nothing to show yet.");
  replace(els.panel, view);
}

function selectTab(tab, focus = false) {
  if (!TABS.includes(tab)) return;
  state.activeTab = tab;
  for (const btn of els.tabs) {
    const selected = btn.dataset.tab === tab;
    btn.setAttribute("aria-selected", selected ? "true" : "false");
    btn.tabIndex = selected ? 0 : -1;
    if (selected && focus) btn.focus();
  }
  renderPanel();
}

/* ---------- inspection ---------- */

function computeModels(results) {
  return {
    security: transformSecurity(results.security),
    tech: transformTech(results.tech),
    whois: transformWhois(results.whois, results.dns),
    brand: transformBrand(results.brand),
  };
}

async function inspect(domain) {
  const id = ++state.requestId;
  state.domain = domain;
  state.loading = true;
  state.results = null;
  state.models = {};
  setTarget(domain);
  els.input.value = domain;
  els.input.classList.remove("invalid");
  els.copyJson.disabled = true;
  els.refresh.disabled = true;
  els.fullReport.href = webReportUrl(domain);
  for (const t of TABS) setTabBadge(t, "");
  renderPanel();

  const results = await fetchAll(domain);
  if (id !== state.requestId) return; // a newer inspection started
  state.results = results;
  state.models = computeModels(results);
  state.loading = false;
  els.refresh.disabled = false;
  els.copyJson.disabled = false;
  updateBadges();
  renderPanel();
}

async function getActiveTabUrl() {
  try {
    if (!ext || !ext.tabs || !ext.tabs.query) return null;
    const tabs = await ext.tabs.query({ active: true, currentWindow: true });
    return tabs && tabs[0] ? tabs[0].url || null : null;
  } catch {
    return null;
  }
}

/* ---------- events ---------- */

els.form.addEventListener("submit", (e) => {
  e.preventDefault();
  const parsed = parseManualDomain(els.input.value);
  if (!parsed.ok) {
    els.input.classList.add("invalid");
    showNotice(parsed.message, true);
    els.input.focus();
    return;
  }
  showNotice("");
  inspect(parsed.domain);
});

els.input.addEventListener("input", () => els.input.classList.remove("invalid"));

els.refresh.addEventListener("click", () => {
  if (state.domain) inspect(state.domain);
  else els.input.focus();
});

for (const btn of els.tabs) {
  btn.addEventListener("click", () => selectTab(btn.dataset.tab));
  btn.addEventListener("keydown", (e) => {
    const i = TABS.indexOf(state.activeTab);
    let next = null;
    if (e.key === "ArrowRight") next = TABS[(i + 1) % TABS.length];
    else if (e.key === "ArrowLeft") next = TABS[(i - 1 + TABS.length) % TABS.length];
    else if (e.key === "Home") next = TABS[0];
    else if (e.key === "End") next = TABS[TABS.length - 1];
    if (next) {
      e.preventDefault();
      selectTab(next, true);
    }
  });
}

els.copyJson.addEventListener("click", async () => {
  if (!state.results || !state.domain) return;
  const json = JSON.stringify(buildExport(state.domain, state.results), null, 2);
  const ok = await copyText(json);
  toast(ok ? "JSON copied" : "Copy failed");
});

els.apiKey.href = RAPIDAPI_PROVIDER;

async function init() {
  selectTab("security");
  const url = await getActiveTabUrl();
  const cls = classifyTabUrl(url);
  if (cls.kind === "ok") {
    await inspect(cls.domain);
  } else {
    setTarget(null);
    showNotice(cls.message);
    renderPanel();
    els.input.focus();
  }
}

init();
