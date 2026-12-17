# Products.SiteReport

A Zope 6 product that reports on any website, in the ZMI and inside your own site: the start page, the network and
the domain, the servers (web server or proxy, and what is behind it), the encryption and the certificate, how the
domain handles mail, how the site protects its visitors, what search engines and social networks find, and what the page loads from others.

It also shows warning signs, and says when a site is **probably a phishing site**: a name like that of a known company in a domain registered a short time ago, or an entry on a
public list. It can follow a short link and tell where it leads, so that you don't have to open it in your browser (the setting *Follow links* switches this off for visitors). A new report says what has changed since the last one,
and reports can be downloaded as PDF files.

Every line has a rating, and advice where something can be better. There is no overall score.

## Requirements

Zope 6 and Python 3.12 or later. Tested with Zope 6.0 and 6.4 on Python 3.14. The packages `cryptography`, `dnspython` and `maxminddb` come along.
To send reports by email it also needs `Products.MailHost` and a mail server; for PDF files the package `reportlab`.

## In the ZMI

Add a *Site Report* to a folder and use its *Check* tab. *Settings* holds the limits for visitors and the domains that are never checked.

A new report is in memory. After an hour (a setting) it moves into the Site Report object, in the ZODB; the *Reports* tab shows where each one is.
There you can also move reports by hand and delete them. The object keeps the newest 1000 (a setting); those moved by hand stay until you delete them.
Reports that are still in memory are lost when Zope restarts. Deleted reports free their space when the database is packed.

## On your website

The address of the object, for example `https://example.org/sitereport`, shows a complete page with the form and the report, if you leave *Page of its own* ticked.

Inside a page of your own, with an object named `sitereport`, one line shows the form, the progress and the report:

	<dtml-var expr="sitereport.report_html(REQUEST)">

Visitors can check names and public IP addresses, see where a link leads, check a site again after 5 minutes, download a report as a PDF file, and send it by email, as a link or as plain text.
There is an optional style sheet, plain values for your own layout, and a place for a captcha: see [On your website](https://github.com/ssurfertuga/Products.SiteReport/blob/main/docs/website.md).

**Everybody who sees the form can start checks from your server.** There are limits, but use a captcha on a public website, and read [Security and privacy](https://github.com/ssurfertuga/Products.SiteReport/blob/main/docs/security.md) first.

## More

- [Installation](https://github.com/ssurfertuga/Products.SiteReport/blob/main/docs/installation.md)
- [On your website](https://github.com/ssurfertuga/Products.SiteReport/blob/main/docs/website.md)
- [What the report says](https://github.com/ssurfertuga/Products.SiteReport/blob/main/docs/report.md), and what it can't see
- [Security and privacy](https://github.com/ssurfertuga/Products.SiteReport/blob/main/docs/security.md)
- [Changes](https://github.com/ssurfertuga/Products.SiteReport/blob/main/CHANGES.md)

## Reporting a problem

Open an issue at <https://github.com/ssurfertuga/Products.SiteReport/issues>. Say which site you checked, what the report said and what you expected, with the versions of
this product and of Zope, and the lines of Zope's event log at that time. Check what you send: a log can contain names of your site.
Report security problems privately, with *Report a vulnerability* at <https://github.com/ssurfertuga/Products.SiteReport/security>, not as an issue.

## Licence

Copyright (c) 2026 Hugo Ramos. Licensed under the Zope Public License 2.1.
