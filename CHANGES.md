# Changes

## 1.1.0 (2026-12)

### New features

- **Where does this link lead?** Enter a short link or any other address: the button follows it on the server, shows the sites on the way and reports on the last one.
- **Setting "Follow links"**: switch off the button *Where does this link lead?* for your visitors, if your server shouldn't open the links they enter. On by default; in the ZMI the button is always there.
- **Warning signs** at the top of every report: a domain registered a short time ago, a known name in a foreign domain, letters that imitate others, a form that sends passwords to another site, and more.
- **"This is probably a phishing site"**, with the reasons: a name like that of a known bank, shop, parcel or crypto company in a domain that is less than 90 days old. The list of about 120 names can be
  changed, and honest sites can be exempted, in the settings.
- Public lists of reported phishing sites (CERT Polska, MetaMask, or your own), downloaded to your server and looked up there. Off until you choose one.
- **A page of its own**: the address of the object, such as `https://example.org/sitereport`, can show the form and the report, without any DTML. On for new objects; for those you already have, switch it on in the settings.
- **What has changed** since the last report of the same site.
- **Download as PDF**, on the website and in the ZMI. Needs the package reportlab: `Products.SiteReport[pdf]`.
- The report says whether a site offers a key exchange that is safe from future quantum computers.
- HTTP/3 is now also found in the DNS, and the report asks the site itself whether it answers (UDP port 443).
- For your own pages: `start(..., follow=True)`, `sitereport_pdf`, and the parts `warnings`, `link` and `changes`.

### Bugs corrected

- Sites that refuse automatic checks: the error page was described as if it were the site, and robots.txt, sitemap and security.txt were reported as missing. Now these lines say that they could not be
  checked, and why. A refusal (429, or a challenge of Cloudflare) is no longer called a problem of the site.
- When somebody entered the address of a page, only its site was checked, without a word about it. Now the report says so.
- Mail programs made addresses of the checked site clickable in complete reports by email. They are now written as `example[.]com`.
- HSTS for 180 days was marked as too short. Now it is accepted.
- A redirect to a name in foreign letters, sent in UTF-8 as some servers do, was read wrongly. Now it is followed like in a browser.

## 1.0.2 (2026-12)

### New features

- Works with Products.ZInSync, which compares and copies objects between Zope servers: the settings of a Site Report are copied, the saved reports and the keys of its forms stay on
  each server. ZInSync is not needed for anything else.

### Bugs corrected

None in this version.

## 1.0.1 (2026-12-16)

### New features

- On computers that use systemd-resolved, as many Ubuntu servers do, the report can now say that signatures are right, for DNSSEC and DANE.

### Bugs corrected

- DNSSEC was reported as "the signatures are wrong" when the name servers of the computer didn't answer one of the questions. Now that needs proof.

## 1.0.0 (2026-12-16)

First release.

- Reports on a website: overview, servers, encryption, with protection against requests to private networks.
- The steps of a report run at the same time, with at most 4 connections to the checked site.
- Network (addresses, owner, name servers, DNSSEC, registration), mail (MX, SPF, DMARC, MTA-STS, DANE, TLS-RPT) and CAA. Needs dnspython.
- Reports move from memory into the object after an hour, or by hand; the list shows where they are; button to delete all.
- Security (headers, cookies, unencrypted parts, security.txt), search and sharing, privacy and technology.
- The user-agent sent to sites is a setting: neutral, that of a browser, or your own.
- Summary, links to the parts and the problems at the top of a report; optional style sheet; optional question before a check, for example a captcha; documentation.
- Raw values of a report are limited, and values of cookies are left out.
- Location of the site and number of its network from the free DB-IP Lite files (optional). Needs maxminddb.
- Public IP addresses can be checked, with a shorter report. *Refused sites* also takes addresses and networks, and counts after redirects.
- *Registered by*: the holder of the domain, when the registry or the registrar publishes it.
- *Check again* for visitors: a button in finished reports, possible 5 minutes after the last check of the site (setting; 0 switches it off).
- Visitors can send a report by email, as a link or complete as plain text, through a MailHost (off until one is chosen). If the report of a link is gone, the page makes a new one by itself.
