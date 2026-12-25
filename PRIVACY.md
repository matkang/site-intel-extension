# Privacy Policy — Site Intel & Security Inspector

_Last updated: 2026-12-26_

## Summary

Site Intel & Security Inspector does **not** collect, store, sell or share personal data. There is no tracking, no analytics, no advertising, no cookies, no accounts and no telemetry.

## What the extension accesses

- **Active tab URL.** When you click the toolbar icon, the extension reads the URL of the active tab (permission `activeTab`) solely to determine the website's hostname. It does not read page content, form data, cookies or browsing history, and it has no access to other tabs.
- **Manual input.** If you type a domain into the input box, that domain is used instead.

## What is sent, and where

To produce the report, the extension sends **only the inspected domain name** (for example `stripe.com`) as part of an HTTPS request to these read-only API endpoints operated by the developer on Cloudflare Workers:

- `https://web-security-audit-api.minjae-nova.workers.dev` — security headers, TLS/CT and CAA audit
- `https://tech-stack-detector-api.minjae-nova.workers.dev` — technology stack detection
- `https://domain-rdap-whois-api.minjae-nova.workers.dev` — WHOIS/RDAP and DNS lookup
- `https://brand-intel-api.minjae-nova.workers.dev` — brand colors, logos and social links

No other information from your browser is sent. As with any HTTPS request, the API host (Cloudflare) processes standard connection metadata such as your IP address to deliver the response; the extension itself does not add identifiers.

The Brand tab may display logo images hosted on the inspected website's own servers or CDNs; loading those images contacts those servers directly, without referrer information (`referrerpolicy="no-referrer"`).

## Local storage

The extension does not use browser storage. Results exist only while the popup is open. *Copy JSON* writes the report to your clipboard only when you click it.

## External links

*Full Web Report* opens `https://saas-audit-tools.minjae-nova.workers.dev/?domain=<domain>` and *Get API Key (RapidAPI)* opens `https://rapidapi.com/user/minjaenova` in a new tab. Those sites have their own privacy policies.

## Data collection declaration

The manifest declares `browser_specific_settings.gecko.data_collection_permissions.required = ["none"]`.

## Contact

Questions: open an issue at <https://github.com/matkang/site-intel-extension/issues>.
