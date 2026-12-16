# Changes

## 1.0.2 (2026-12)

- Works with Products.ZInSync, which compares and copies objects between Zope servers: the settings of a Site Report are copied, the saved reports and the keys of its forms stay on
  each server. ZInSync is not needed for anything else.

## 1.0.1 (2026-12-16)

- Fixed: DNSSEC was reported as "the signatures are wrong" when the name servers of the computer didn't answer one of the questions. Now that needs proof.
- On computers that use systemd-resolved, as many Ubuntu servers do, the report can now say that signatures are right, for DNSSEC and DANE.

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
