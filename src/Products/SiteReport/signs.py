"""Signs that a site may be dishonest, and when the report calls it a phishing site.

It does so when a public list names the site, or when two things come together: a known name in a domain that isn't the owner's, and a domain registered a short
time ago. It never calls a site safe.
"""

from urllib.parse import urlsplit

from Products.SiteReport import known
from Products.SiteReport import net
from Products.SiteReport.page import join
from Products.SiteReport.rows import INFO
from Products.SiteReport.rows import PROBLEM
from Products.SiteReport.rows import days
from Products.SiteReport.rows import days_until
from Products.SiteReport.rows import row
from Products.SiteReport.rows import section

YOUNG = 90                   # days since the registration
OLD = 730                    # from here on, a known name in the domain itself is more likely a partner, a fan or the owner in another country
ID, TITLE, PHISHING = "warnings", "Warning signs", "Phishing"
REMINDER = "The ratings in the other parts judge the technology, not whether a site is honest."


class Facts:
	"""What the checks found. Unknown values stay None."""

	def __init__(self):
		self.registered = None         # date
		self.secure = self.trusted = self.takes_mail = None
		self.refuses = False
		self.pages = []                # (address, Page) of the start page and of the page a link opens
		self.way = None                # the links.Way of an entered link
		self.reports = []              # [lists.Report] of the public lists


def _age(registered):
	return None if registered is None else -days_until(registered)


def _name_row(match, host):
	name, own = match.known.name, ", ".join(match.known.domains[:3])
	if match.how == known.CONTAINS:
		value = f"contains “{name}”, but the site is not under a known domain of its owner"
	else:
		value = f"looks like “{name}”, but is written differently"
	return row("Known name", value, INFO, "", "", f"{net.show_host(host)}; known: {own}")


def _foreign_forms(pages, domain):
	"""The other sites that forms for passwords or card numbers send to."""
	found = []
	for address, page in pages:
		own = (urlsplit(address).hostname or "").removeprefix("www.")
		for action in page.secrets:
			target = (urlsplit(join(address, action)).hostname or "") if action else ""
			if known.inside(own, [domain]) and known.inside(target, [domain]):
				continue
			if target and target != own and not target.endswith("." + own) and not own.endswith("." + target.removeprefix("www.")):
				found.append(net.show_host(net.clean(target, 120)))
	return list(dict.fromkeys(found))


def _list_row(reports):
	named = [r for r in reports if r.listed]
	if named:
		return row("Public lists", f"named on {' and '.join(r.label for r in named)}", INFO, "", "", "; ".join(r.copy for r in named))
	read = [r for r in reports if r.copy]
	if read:
		return row("Public lists", "not named", INFO, "", "", "; ".join(f"{r.label}, {r.copy}" for r in read))
	return row("Public lists", "could not be checked", INFO, "", "", "there is no copy of a list yet")


def warnings(host, domain, names, exempt, facts):
	"""The section with the signs, for the top of the report."""
	if known.inside(host, exempt):
		return section(ID, TITLE, [row(TITLE, "not looked for", INFO, "", "", "this site is exempted in the settings")])
	match, age = known.find(host, domain, names), _age(facts.registered)
	young = age is not None and age < YOUNG
	if match is not None and not match.below and age is not None and age >= OLD:
		match = None
	listed = any(r.listed for r in facts.reports)
	phishing = listed or match is not None and young
	rows = []
	if match is not None:
		rows.append(_name_row(match, host))
	if known.imitates(host):
		rows.append(row("Letters", "the name uses letters of another script that look like plain ones", INFO, "Compare the address with the one you expect.", "", net.show_host(host)))
	if young:
		rows.append(row("Age of the domain", f"registered {days(max(0, age))} ago", INFO, "" if phishing else "New sites can be honest. Be careful with passwords and payments.", "", f"on {facts.registered:%Y-%m-%d}"))
	way = facts.way
	if way is not None and len(way.hosts) > 1 and not known.inside(way.hosts[0], [domain]):
		rows.append(row("Link", f"the link to {net.show_host(way.hosts[0])} leads to another site", INFO, "", "", f"it ends at {net.show_host(way.hosts[-1])}"))
	forms = _foreign_forms(facts.pages, domain)
	if forms:
		rows.append(row("Forms", f"a password or card number is sent to another site: {', '.join(forms[:3])}", INFO, "" if phishing else "Some sites use a service for this. Enter nothing if you don't know it."))
	if facts.secure is False:
		rows.append(row("Encryption", "none: what you enter can be read on the way", INFO))
	elif facts.trusted is False:
		rows.append(row("Encryption", "browsers don't trust the certificate", INFO))
	if phishing and facts.takes_mail is False:
		rows.append(row("Mail", "the domain has no mail servers", INFO))
	if phishing and facts.refuses:
		rows.append(row("Answer", net.REFUSES, INFO))
	if not rows and not listed:
		rows.append(row(TITLE, "none found", INFO, "", "", "that doesn't prove that the site is honest"))
	if facts.reports:
		rows.insert(0 if listed else len(rows), _list_row(facts.reports))
	if phishing:
		rows.insert(0, row(PHISHING, "This is probably a phishing site", PROBLEM, "Don't enter passwords, card numbers or recovery words there, and don't download anything.", "", "judged by the signs below; this can be wrong"))
	rows[-1]["advice"] = f"{rows[-1]['advice']} {REMINDER}".strip()
	return section(ID, TITLE, rows)
