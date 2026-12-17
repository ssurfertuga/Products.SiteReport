"""The emails visitors can send: a link to a report, or the whole report as plain text. Nothing in them is written by the visitor."""

import re
import textwrap
import time
from email.message import EmailMessage
from email.utils import formatdate
from email.utils import make_msgid

from Products.SiteReport import net
from Products.SiteReport import report as reports

LINK, COMPLETE = "link", "complete"
WIDTH = 76
LOCAL = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*")


def parse_address(text):
	"""One mail address, checked; net.SiteError with a message for the visitor."""
	local, _at, domain = (text.strip() if isinstance(text, str) else "").rpartition("@")
	try:
		if len(local) <= 64 and LOCAL.fullmatch(local):
			return f"{local}@{net.check_host(domain)}"
	except net.SiteError:
		pass
	raise net.SiteError("enter one valid email address")


def _wrap(text, first="", later=""):
	return textwrap.fill(net.clean(text, 1000), WIDTH, initial_indent=first, subsequent_indent=later, break_long_words=False, break_on_hyphens=False)


def _heading(text, line):
	return ["", text, line * len(text)]


def _name(line):
	"""The name of a line. Only those about cookies contain a word of the checked site."""
	return net.defuse(line["name"]) if line["name"].startswith("Cookie ") else line["name"]


def report_text(found):
	"""The report as plain text. What comes from the checked site is written so that mail programs don't make its addresses clickable."""
	safe = net.defuse
	rows = [(s, r) for s in found["sections"] for r in s["rows"]]
	counts = [(rating, sum(r["rating"] == rating for _s, r in rows)) for rating in (reports.PROBLEM, reports.IMPROVE, reports.GOOD)]
	lines = [", ".join(f"{rating}: {number}" for rating, number in counts)]
	problems = [r for _s, r in rows if r["rating"] == reports.PROBLEM]
	if problems:
		lines += _heading("First of all", "=")
		lines += [_wrap(f"{_name(r)}: {safe(r['value'])}", "* ", "  ") for r in problems]
	for section in found["sections"]:
		lines += _heading(section["title"], "=")
		for r in section["rows"]:
			certainty = f" ({r['certainty']})" if r["certainty"] else ""
			lines.append(_wrap(f"[{r['rating']}] {_name(r)}: {safe(r['value'])}{certainty}", "", "    "))
			if r["source"]:
				lines.append(_wrap(f"Source: {safe(r['source'])}", "    ", "    "))
			if r["advice"]:
				lines.append(_wrap(f"Advice: {r['advice']}", "    ", "    "))
	if found.get("credit"):
		lines += ["", f"{found['credit']['text']}: {found['credit']['url']}"]
	return "\n".join(lines)


def compose(found, kind, link, page_host, sender, recipient):
	"""The message for one recipient."""
	checked = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(found["created"]))
	parts = [
		_wrap(f"Site report of {net.defuse(found['name'])}, checked on {checked}."),
		("The report on the website:" if kind == COMPLETE else "Read the report here:") + f"\n{link}",
		_wrap("If the report is no longer there, the page makes a new one."),
	]
	if kind == COMPLETE:
		parts.append(report_text(found))
	parts.append("-- \n" + _wrap(f"Somebody entered your address on {page_host} to send you this report. If you don't expect it, you can ignore this email."))
	message = EmailMessage()
	message["From"] = sender
	message["To"] = recipient
	message["Subject"] = f"Site report: {net.defuse(found['host'])}"
	message["Date"] = formatdate()
	message["Message-ID"] = make_msgid(domain=sender.rpartition("@")[2])
	message["Auto-Submitted"] = "auto-generated"
	message.set_content("\n\n".join(parts) + "\n", cte="quoted-printable")
	return message
