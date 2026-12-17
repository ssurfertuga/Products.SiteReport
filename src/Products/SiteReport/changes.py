"""What is different from the last report of the same site. Only lines that stay the same while nobody changes the site are compared."""

import re
import time

from Products.SiteReport.net import clean
from Products.SiteReport.rows import INFO
from Products.SiteReport.rows import NOT_CHECKED
from Products.SiteReport.rows import row
from Products.SiteReport.rows import section

ID = "changes"
TEXTS = 1                    # one more when a new version of this product writes one of the compared lines differently: older reports are then not compared
MOST = 25
LINES = {
	"overview": ("Final address", "Answer", "Title", "Description", "Language"),
	"network": ("Network owner", "Network owner, IPv6", "Name servers", "DNSSEC", "Registered by", "Registrar", "Registered", "Expires", "Transfer lock"),
	"servers": ("From the visitor inwards",),
	"encryption": ("Trusted", "Connection", "Current versions", "Outdated versions", "Post-quantum key exchange", "HTTP/2", "Unencrypted address", "Only encrypted (HSTS)", "Allowed issuers (CAA)"),
	"certificate": ("Valid", "Names", "Issuer", "Key"),
	"mail": ("Mail servers (MX)", "Allowed senders (SPF)", "Faked mail (DMARC)", "Encrypted delivery (MTA-STS)", "Encrypted delivery (DANE)", "Reports on delivery (TLS-RPT)"),
	"security": ("Allowed content (CSP)", "Shown inside other sites", "File types", "Address passed on to other sites", "Camera, microphone, location", "Unencrypted parts", "Contact for security (security.txt)"),
	"sharing": ("Search engines", "Main address (canonical)", "robots.txt", "Sitemap", "Share preview (Open Graph)", "Share preview on X", "Structured data", "Languages (hreflang)"),
	"technology": ("Loaded from other sites", "Statistics and advertising", "Consent tool", "Embedded services", "Fonts", "Built with"),
}
STEADY = {                   # what changes by itself is cut off: (line, pattern)
	"Valid": r",[^,]*$", "Expires": r",[^,]*$", "Connection": r",.*$", "Contact for security (security.txt)": r"; (?:valid until|expired on) .*$", "Sitemap": r": \d.*$",
}
UNSORTED = ("Name servers", "Names", "Mail servers (MX)", "Loaded from other sites", "Structured data", "Languages (hreflang)")
UNKNOWN = (NOT_CHECKED, "not checked", "not available")


def _lines(report):
	"""{(section, line): value}"""
	return {(s["id"], r["name"]): r["value"] for s in report["sections"] for r in s["rows"] if r["name"] in LINES.get(s["id"], ())}


def _steady(name, value):
	if name in STEADY:
		value = re.sub(STEADY[name], "", value)
	return ", ".join(sorted(value.split(", "))) if name in UNSORTED else value


def changes(old, sections):
	"""The section about the changes since the report old. sections: those of the new one."""
	before, now = _lines(old), _lines({"sections": sections})
	titles = {s["id"]: s["title"] for s in sections}
	rows = []
	for place, name in [(place, name) for place, names in LINES.items() for name in names]:
		one, two = before.get((place, name)), now.get((place, name))
		if one is None or two is None or one.startswith(UNKNOWN) or two.startswith(UNKNOWN) or _steady(name, one) == _steady(name, two):
			continue
		rows.append(row(f"{titles[place]}: {name}", f"{clean(two, 200)}", INFO, "", "", f"before: {clean(one, 200)}"))
	if len(rows) > MOST:
		rows[MOST:] = [row("More changes", len(rows) - MOST, INFO)]
	when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(old["created"]))
	return section(ID, f"Changes since {when}", rows or [row("Changes", "none", INFO, "", "", "addresses, times and sizes are not compared")])
