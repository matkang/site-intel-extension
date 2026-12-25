# Site Intel & Security Inspector

A Manifest V3 browser extension for **Firefox (Add-ons / AMO)** and **Chrome** that inspects the website in your active tab — or any domain you type — and shows its **security grade, technology stack, WHOIS/DNS registration and brand assets** in a compact 420 px developer-console popup.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Manifest V3](https://img.shields.io/badge/Manifest-V3-informational)
![Permissions](https://img.shields.io/badge/permissions-activeTab%20%2B%204%20API%20hosts-success)

## Features

- **Auto-detects the active tab's hostname.** Browser pages (`about:`, `chrome://`, extension pages), `localhost` and private IP addresses show a helpful message, and the manual input lets you inspect any public domain or URL.
- **Security tab** — A+ to F grade badge, 0–100 score, HSTS / CSP / cookies / CAA / TLS (CT) expiry summary, security.txt status and the top findings with fixes.
- **Tech Stack tab** — detected technologies (315+ signatures) grouped by category with high / medium / low confidence pills.
- **WHOIS / DNS tab** — registrar, creation date, domain age, expiry countdown, transfer lock, DNSSEC, nameservers, A / MX records and domain status codes (RDAP).
- **Brand tab** — brand color swatches (click to copy the hex value), logo and icon assets, and social profile links.
- **Footer** — *Copy JSON* (full raw responses), *Full Web Report* (opens the free web audit tool for the same domain) and *Get API Key (RapidAPI)*.
- Light and dark themes follow your system preference. Loading skeletons while the four APIs respond in parallel.

## Privacy & permissions

| Permission | Why |
| --- | --- |
| `activeTab` | Read the active tab's URL **only when you click the toolbar icon**, to detect the hostname. No access to page content. |
| `https://web-security-audit-api.minjae-nova.workers.dev/*` | Security headers, TLS/CT, CAA audit |
| `https://tech-stack-detector-api.minjae-nova.workers.dev/*` | Technology detection |
| `https://domain-rdap-whois-api.minjae-nova.workers.dev/*` | WHOIS/RDAP and DNS lookup |
| `https://brand-intel-api.minjae-nova.workers.dev/*` | Brand colors, logos, social links |

- No tracking, analytics, cookies, storage or accounts. `data_collection_permissions: { "required": ["none"] }`.
- Only the inspected **domain name** is sent to the read-only APIs above.
- No remote code: all JavaScript is packaged, a strict Content-Security-Policy is declared, and the UI is built with `createElement` / `textContent` only (no `innerHTML`, no `eval`).

See [PRIVACY.md](PRIVACY.md).

## Install from source

**Firefox:** open `about:debugging#/runtime/this-firefox` → *Load Temporary Add-on…* → select `src/manifest.json`.

**Chrome:** open `chrome://extensions` → enable *Developer mode* → *Load unpacked* → select the `src/` folder.

## Development

```bash
npm install          # dev dependencies: web-ext, jsdom
npm run icons        # regenerate PNG icons (Python 3 + Pillow)
npm run build        # copy runtime files from src/ to dist/
npm test             # unit tests (node:test)
npm run lint         # build + web-ext lint (Mozilla AMO validator)
npm run package      # build + site-intel-inspector-<version>.zip (manifest.json at root)
npm run check        # build + test + lint + package
```

The packaged `site-intel-inspector-1.0.0.zip` is ready for upload at
<https://addons.mozilla.org/en-US/developers/addon/submit/distribution>.

### Project layout

```
src/
  manifest.json        MV3 manifest (Firefox gecko id, strict CSP, minimal permissions)
  popup.html/.css/.js  Popup UI and controller
  lib/domain.js        Tab URL classification, manual input parsing, domain validation
  lib/api.js           API endpoints, parallel fetch with timeouts, JSON export
  lib/transform.js     API response -> view models
  lib/dom.js           Safe DOM construction helpers
  icons/               16 / 48 / 128 px PNG icons
scripts/               Icon generator, build and deterministic zip packaging
tests/                 Unit tests and recorded API fixtures
```

## APIs & related products

The extension is powered by free, read-only endpoints of the Minjae Nova APIs. For automation, bulk lookups and higher quotas, get an API key on RapidAPI:

- RapidAPI provider page: <https://rapidapi.com/user/minjaenova>
  - [Global Web Security Headers, TLS and Vulnerability Posture](https://rapidapi.com/minjaenova/api/global-web-security-headers-tls-and-vulnerability-posture)
  - [Global Website Tech Stack, SaaS and DNS Detector](https://rapidapi.com/minjaenova/api/global-website-tech-stack-saas-and-dns-detector)
  - [Global Domain WHOIS, RDAP, Availability and DNS Intelligence](https://rapidapi.com/minjaenova/api/global-domain-whois-rdap-availability-and-dns-intelligence)
  - [Global Company Brand, Logo, Colors and Social Intelligence](https://rapidapi.com/minjaenova/api/global-company-brand-logo-colors-and-social-intelligence)
- Free web audit tool: <https://saas-audit-tools.minjae-nova.workers.dev>

## License

MIT © 2026 Minjae Kang
