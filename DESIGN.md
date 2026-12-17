# Design of Products.SiteReport

**Purpose:** a visitor enters a web address and gets a report about that site, inside the site's own design, with advice.
Users: every visitor. Zope 6, Python 3.12+. General purpose, nothing specific to one installation.

## Objects and display
One object type, *Site Report*, added to the website's folder. The ZMI and the website use the same checks and the same saved reports.

### In the ZMI
- Tabs: Check, Reports, Settings, About.
- *Check*: enter an address, see the full report, with the raw values (headers, DNS records) that visitors don't get by default. *Check again* ignores the saved report.
- *Reports*: all reports, with time, duration, errors and where they are (memory or object); open them, move them into the object, delete the chosen ones or all.
- Permissions: *SiteReport: Check sites* (ZMI, scripts; Manager), *SiteReport: View reports* (website; Anonymous by default, can be taken away), *SiteReport: Manage settings*.
- Managers are not bound by the visitor limits, but by the address protection: private addresses stay refused.

### From DTML
| Method | Gives |
|---|---|
| `report_html(REQUEST)` | Form, progress and report, ready to use |
| `form_html(REQUEST)` | Only the form |
| the object itself | A complete page, if the setting *Page of its own* is on (`__browser_default__`, `sitereport_html`) |
| `result_html(REQUEST)` | Only the progress or the report |
| `start(address, REQUEST, again=False, follow=False)` | Starts a check or finds the saved one; returns its key. Visitor limits apply |
| `send(key, address, REQUEST, complete=False)` | Sends a finished report by email, as a link or complete |
| `report(key)` | The report as plain values: state, address, time, sections with rows (name, value, rating, advice, certainty, source) |
| `section(key, name)` | One section, for example only `encryption` |

- All values are plain text: write them with `html_quote`. The `_html` methods are already escaped.
- `start` only by POST from the website, so that links and search engines can't start checks.
- Two examples in the documentation: one line for everything, and an own layout with `dtml-in`.
- HTML with class names, no styles of its own on the website; an optional small stylesheet to copy. Works without JavaScript.
- Each row has a rating (good, improve, problem, info) and one sentence of advice. No overall score: it would pretend to be exact.

## Sections, version 1
1. Overview: title, description, language, icon, final address, redirects
2. Network: IPv4, IPv6, reverse DNS, network owner, AS, country, name servers, DNSSEC, registrar, holder (name only, persons too), registration and expiry date (RDAP)
3. Servers: what answers the visitor, and what is behind it (see below)
4. Encryption, as detailed as possible: certificate (names, issuer, key type and size, signature, valid from/to, days left, serial number, fingerprint), each certificate of the chain,
	trusted or not and why, name matches or not, TLS versions offered (1.2, 1.3, and whether old ones are still accepted), cipher, HTTPS redirect, HSTS, CAA
5. Mail: MX, SPF, DMARC, MTA-STS, TLS-RPT, DANE
6. Security: headers, cookies of the start page, security.txt
7. Search and sharing: share tags, canonical, robots.txt, sitemap, structured data, languages
8. Privacy and technology: external hosts, known trackers, recognisable software, compression, HTTP/2, page size, response time

Since 1.1.0: warning signs with the notice "This is probably a phishing site" (a known name in a foreign domain registered less than 90 days ago, or an entry on a public list; never "safe"),
following an entered link, post-quantum key exchange, HTTP/3, comparison with an earlier report, PDF. Later: other languages. Never: rank, a risk score, getting around a site's block.

## Servers: front and back
- Shown as a chain: CDN or protection service (if any) → web server / reverse proxy → application server → application and language.
- Sources, only from normal answers: `Server`, `Via`, `X-Powered-By`, `X-Generator`, CDN headers, names of cookies, the generator tag, typical paths in the page's own links, network owner.
- Each entry says how sure it is and why: *stated* (the server says so), *likely* (typical signs), *hidden*. Never a guess shown as a fact: proxies can hide or change all of this.
- Example: nginx (`Server`) → waitress (`Via`) → Zope, Python (`X-Powered-By`).
- Advice when exact version numbers are visible.

## How it runs
- The request only starts a job; a small pool of own threads (default 2) does the work, at most 25 s per report. The page shows what is finished and reloads itself. Zope's threads never wait for other sites.
- Reports stay in memory for 1 hour, then a background thread moves them into one object inside the Site Report (ZODB). They can also be moved by hand. The object keeps a limited number (default 1000), so visitors can't make the ZODB grow without end; reports moved by hand are not counted. Reports still in memory are gone after a restart.

## Protection
- Only http/https on ports 80 and 443. Private, local and reserved addresses refused; the checked address is the one connected to, again after each redirect.
- An entered link is opened only by its own button; only names of sites are kept. Public lists are downloaded whole and looked up here, so no checked name is sent out.
- A few requests per site, start page plus robots.txt, sitemap.xml, security.txt; size and time limits; neutral User-Agent (without product name and version) with an optional contact; in the settings also names of real browsers or an own text. No port scans, no guessing of paths, no login attempts.
- Reports by email: MailHost of the site, POST only, the same question as before a check, no text by the visitor, limits per visitor, recipient and in total. The link names the site, so a page whose report is gone sends the form by a script and a new report appears.
- Limits per visitor and in total; same site at most once an hour, or after a shorter time with the button *Check again* (a setting, 5 minutes by default, 0 switches it off); list of refused domains. Visitors' addresses only in memory.
- Optional check before a report (for example a captcha the site already has) by naming a method of the site.
- Everything from outside is escaped; nothing of it is loaded by the visitor's browser (no foreign icons or images).
- Reports are `noindex`, so search engines don't start or store them.

## Copying between servers
A handler for Products.ZInSync (`zinsync.py`, entry point `zinsync.types`): settings are copied, the saved reports, the identity and the key of the forms are not. The module is imported only by ZInSync.

## Packages
dnspython, cryptography, maxminddb; Products.MailHost only for emails, reportlab only for PDF files. The question for HTTP/3 and the one for the key exchange are written here: a whole QUIC or TLS library isn't needed for one packet. Lists of trackers and software: own, short ones; existing lists have licences that don't fit.
