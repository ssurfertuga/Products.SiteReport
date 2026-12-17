"""Where an entered link leads: follows its redirects. Only the names of the sites leave this module, never the rest of an address: it can contain private codes."""

import re
from urllib.parse import urljoin
from urllib.parse import urlsplit

from Products.SiteReport import net
from Products.SiteReport import page as pages
from Products.SiteReport.net import SiteError
from Products.SiteReport.rows import INFO
from Products.SiteReport.rows import row
from Products.SiteReport.rows import section

SECONDS = 10                 # most time for following a link
SMALL = 20000                # characters: only pages this small count as "sends visitors on by a script"
SCRIPT = re.compile(r"\blocation(?:\.href)?\s*=[^=]|\blocation\.(?:replace|assign)\s*\(")


class Way:
	"""The sites on the way, the last one first reached by a real answer."""

	def __init__(self):
		self.hosts = []
		self.status = 0
		self.problem = self.further = ""
		self.page = pages.Page()           # the page the link opens
		self.url = ""                      # its address; stays in memory

	def add(self, host):
		if not self.hosts or self.hosts[-1] != host:
			self.hosts.append(host)


def _name(address):
	try:
		return net.show_host(net.clean(urlsplit(address).hostname or "", 120))
	except ValueError:
		return ""


def follow(link, budget, agent):
	"""The Way of a link from net.parse_entry. SiteError when it can't be opened at all."""
	way, url, guessed = Way(), "https:" + link if link.startswith("//") else link, link.startswith("//")
	for _step in range(net.MAX_REDIRECTS + 1):
		try:
			answer = net.get(url, budget, agent)
		except SiteError as exc:
			if way.hosts:
				way.problem = f"the next site, {_name(url) or 'without a name'}, could not be opened: {exc}"
				return way
			if not guessed or isinstance(exc, net.Refused):
				raise
			url, guessed = "http:" + link, False
			continue
		way.add(answer.host)
		way.status, way.url = answer.status, answer.url
		target = net.location(answer)
		if answer.status not in (301, 302, 303, 307, 308) or not target:
			_look_at_the_end(way, answer)
			return way
		try:
			url = urljoin(url, target).split("#", 1)[0]
			urlsplit(url).port
		except ValueError:
			way.problem = "the last redirect goes to an address that isn't valid"
			return way
	way.problem = "the link redirects too often"
	return way


def _look_at_the_end(way, answer):
	why = net.unreadable(answer)
	if why:
		way.problem = f"it ends with {answer.status}: {why}"
		return
	way.page = page = pages.read(answer)
	if page.refresh:
		next_name = _name(pages.join(answer.url, page.refresh))
		if next_name and next_name != net.show_host(answer.host):
			way.further = f"this page sends visitors on to {next_name} by itself; that step was not followed"
	elif len(answer.body) < SMALL and any(SCRIPT.search(text) for text in page.scripts):
		way.further = "this page can send visitors on by a script; scripts are not run here"


def link_section(way):
	names = [net.show_host(host) for host in way.hosts]
	rows = [row("Way", " → ".join(names) if len(names) > 1 else f"stays on {names[0]}", INFO, "", "", "only the names of the sites; the rest of the address is not kept")]
	if way.problem:
		rows.append(row("End of the way", way.problem, INFO))
	if way.further:
		rows.append(row("Further", way.further, INFO, "The link can lead to yet another site in a browser."))
	rows.append(row("This report", f"is about the start page of {names[-1]}, not about the page the link opens", INFO))
	return section("link", "The link", rows)
