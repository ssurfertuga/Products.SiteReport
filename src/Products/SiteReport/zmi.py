"""The ZMI pages of a Site Report object."""

import ipaddress
import os
import re
import time
from urllib.parse import urlencode

import transaction
from AccessControl import ClassSecurityInfo
from AccessControl.class_init import InitializeClass
from AccessControl.Permissions import view_management_screens
from App.special_dtml import DTMLFile
from ZPublisher import zpublish

from Products.SiteReport import about
from Products.SiteReport import agents
from Products.SiteReport import jobs
from Products.SiteReport import locations as location_files
from Products.SiteReport import mails
from Products.SiteReport import net
from Products.SiteReport import permissions
from Products.SiteReport import report as reports
from Products.SiteReport import store

BADGES = {reports.GOOD: "badge-success", reports.IMPROVE: "badge-warning", reports.PROBLEM: "badge-danger", reports.INFO: "badge-light"}
BUSY = (reports.WAITING, reports.RUNNING)
PAGE_ROWS = 100


def _string(value):
	return value.strip() if isinstance(value, str) else ""


def _keys(value):
	return [value] if isinstance(value, str) else [key for key in value if isinstance(key, str)]


def _refused(text):
	"""One line of the refused sites: a domain, an address or a network."""
	try:
		return str(ipaddress.ip_network(net.as_address(text) or text, strict=False)).removesuffix("/32").removesuffix("/128")
	except ValueError:
		return net.check_host(text)


class ManagementPages:
	security = ClassSecurityInfo()

	security.declarePrivate("_page", "_check")

	_check_page = DTMLFile("www/check", globals())
	_reports_page = DTMLFile("www/reports", globals())
	_settings_page = DTMLFile("www/settings", globals())
	_about_page = DTMLFile("www/about", globals())

	def _page(self, page, REQUEST, tab, **values):
		values.setdefault("page_message", "")
		values.setdefault("page_error", "")
		values["form_token"] = self._form_token()
		values["here_url"] = self.absolute_url()
		REQUEST.RESPONSE.setHeader("Cache-Control", "no-store")
		return getattr(self, page)(self, REQUEST, management_view=tab, sitereport_page=values)

	@security.protected(permissions.CHECK)
	@zpublish
	def manage_check(self, REQUEST, key=""):
		"""Enter a site to check, or see a report."""
		return self._check(REQUEST, _string(key))

	def _check(self, REQUEST, key="", address="", error=""):
		from Products.SiteReport.sitereport import present

		values = {"address": address, "shown": False, "answers": [], "records": [], "key": key}
		if key:
			found = self._find(key)
			values.update(present(found), shown=True)
			if found is not None:
				values["address"] = found["host"]
				for count in values["r_counts"]:
					count["n_badge"] = BADGES[count["n_rating"]]
				for section in values["r_sections"]:
					for row in section["s_rows"]:
						row["w_badge"] = BADGES[row["w_rating"]]
				values["answers"] = [
					{"a_url": a["url"], "a_status": a["status"], "a_address": a["address"], "a_headers": "\n".join(f"{k}: {v}" for k, v in a["headers"])}
					for a in found["answers"]
				]
				values["records"] = [{f"d_{k}": v for k, v in r.items()} for r in found["records"]]
				if found["state"] in BUSY:
					REQUEST.RESPONSE.setHeader("Refresh", "2")
		return self._page("_check_page", REQUEST, "Check", page_error=error, **values)

	@security.protected(permissions.CHECK)
	@zpublish(methods="POST")
	def manage_startCheck(self, REQUEST, address="", again=""):
		"""Check a site. The limits for visitors don't apply here, the refused addresses do."""
		self._check_form(REQUEST)
		address = _string(address)
		try:
			key = self._start(address, again=bool(again))
		except (net.SiteError, jobs.Busy) as exc:
			return self._check(REQUEST, address=address[:200], error=str(exc))
		REQUEST.RESPONSE.redirect(f"{self.absolute_url()}/manage_check?{urlencode({'key': key})}", status=303)

	@security.protected(permissions.CHECK)
	@zpublish
	def manage_reports(self, REQUEST, page="1", confirm=""):
		"""The reports, in memory and in this object. confirm: ask on the page whether all shall be deleted."""
		saved = self.saved_reports()
		found = [(key, s, "object, kept" if s["kept"] else "object") for key, s in saved.summaries()] if saved is not None else []
		known = {key for key, _summary, _where in found}
		found += [(key, store.summary(r), "memory") for key, r in self._runner().all(self._settings()) if key not in known]
		found.sort(key=lambda item: item[1]["created"], reverse=True)
		pages = max(1, -(-len(found) // PAGE_ROWS))
		number = min(max(1, int(page)), pages) if re.fullmatch(r"[0-9]{1,6}", _string(page)) else 1
		address = self.absolute_url()
		rows = [
			{
				"p_key": key, "p_link": f"{address}/manage_check?{urlencode({'key': key})}", "p_name": s["name"], "p_state": s["state"], "p_error": s["error"],
				"p_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(s["created"])), "p_seconds": s["seconds"] or "", "p_problems": s["problems"], "p_where": where,
			}
			for key, s, where in found[(number - 1) * PAGE_ROWS:number * PAGE_ROWS]
		]
		return self._page(
			"_reports_page", REQUEST, "Reports", rows=rows, total=len(found), page_number=number, pages=pages, minutes=self.keep, stored=self.stored, asking=confirm == "all",
			newer=f"{address}/manage_reports?page={number - 1}" if number > 1 else "", older=f"{address}/manage_reports?page={number + 1}" if number < pages else "",
		)

	security.declarePrivate("_reports_changed")

	def _reports_changed(self, REQUEST, change, *args):
		"""Change the reports in memory once the change in the ZODB is certain, and show the list."""
		transaction.get().addAfterCommitHook(lambda done: change(*args) if done else None)
		REQUEST.RESPONSE.redirect(f"{self.absolute_url()}/manage_reports", status=303)

	@security.protected(permissions.CHECK)
	@zpublish(methods="POST")
	def manage_saveReports(self, REQUEST, keys=()):
		"""Move the chosen reports into this object. Running ones stay in memory. Those already here are kept from now on."""
		self._check_form(REQUEST)
		runner, settings, keys = self._runner(), self._settings(), _keys(keys)
		items = [(key, r) for key in keys if (r := runner.get(key, settings)) is not None and r["state"] not in BUSY]
		if items:
			self.saved_reports(create=True).add(items, self.stored, kept=True)
		if self.saved_reports() is not None:
			self.saved_reports().keep(keys)
		self._reports_changed(REQUEST, runner.moved, [key for key, _report in items])

	@security.protected(permissions.CHECK)
	@zpublish(methods="POST")
	def manage_removeReports(self, REQUEST, keys=()):
		"""Delete the chosen reports."""
		self._check_form(REQUEST)
		keys = _keys(keys)
		if self.saved_reports() is not None:
			self.saved_reports().remove(keys)
		self._reports_changed(REQUEST, self._runner().remove, keys)

	@security.protected(permissions.CHECK)
	@zpublish(methods="POST")
	def manage_removeAllReports(self, REQUEST, confirmed=""):
		"""Delete all reports, in memory and in this object, after a question on the page."""
		self._check_form(REQUEST)
		if confirmed != "yes":
			REQUEST.RESPONSE.redirect(f"{self.absolute_url()}/manage_reports?confirm=all#confirm", status=303)
			return
		if self.saved_reports() is not None:
			self.saved_reports().clear()
		self._reports_changed(REQUEST, self._runner().clear)

	@security.protected(permissions.SETTINGS)
	@zpublish
	def manage_settings(self, REQUEST):
		"""Settings and limits."""
		return self._settings_form(REQUEST)

	security.declarePrivate("_settings_form", "_location_files")

	def _location_files(self, folder):
		"""Which location files are in the folder, as text. ValueError when there are none."""
		if len(folder) > 500 or not os.path.isabs(folder):
			raise ValueError("location files: enter the whole path of the folder, beginning with /")
		try:
			found = location_files.available(folder)
		except (OSError, ValueError):
			raise ValueError("location files: this folder doesn't exist, or Zope may not read it") from None
		if not found:
			raise ValueError("location files: there is no DB-IP Lite file (.mmdb) in this folder")
		return "In use: " + ", ".join(f"{kind} ({month})" for kind, month in found) + "."

	def _settings_form(self, REQUEST, message="", error=""):
		from Products.SiteReport.sitereport import LIMITS

		values = {name: getattr(self, name) for name in LIMITS}
		files = ""
		if self.locations:
			try:
				files = self._location_files(self.locations)
			except ValueError as exc:
				files = f"Not in use: {exc}."
		return self._page("_settings_page", REQUEST, "Settings", page_message=message, page_error=error, title_value=self.title, form_method=self.form_method, check_method=self.check_method, mail_host=self.mail_host, mail_from=self.mail_from, locations=self.locations, location_state=files, contact=self.contact, agents=agents.choices(self.agent_kind, self.contact), agent_own=self.agent_own if self.agent_kind == agents.OWN else "", refused_text="\n".join(self.refused), **values)

	@security.protected(permissions.SETTINGS)
	@zpublish(methods="POST")
	def manage_editSettings(self, REQUEST, title="", contact="", refused="", form_method="", check_method="", locations="", mail_host="", mail_from="", agent_kind=agents.NEUTRAL, agent_own=""):
		"""Save the settings."""
		from Products.SiteReport.sitereport import LIMITS

		self._check_form(REQUEST)
		try:
			numbers = {}
			for name, (least, most) in LIMITS.items():
				text = _string(REQUEST.form.get(name))
				if not re.fullmatch(r"[0-9]{1,6}", text) or not least <= int(text) <= most:
					raise ValueError(f"{name}: enter a number from {least} to {most}")
				numbers[name] = int(text)
			contact = _string(contact)
			if len(contact) > 200 or not re.fullmatch(r"[!-'*-:<-~]*", contact):
				raise ValueError("contact: enter a web or mail address, without spaces, brackets and semicolons")
			agent_kind = _string(agent_kind)
			agent_own = _string(agent_own) if agent_kind == agents.OWN else ""
			if agent_kind not in (agents.NEUTRAL, agents.OWN, *agents.BROWSERS):
				raise ValueError("user-agent sent to sites: choose one from the list")
			if len(agent_own) > 300 or not re.fullmatch(r"[ -~]*", agent_own) or agent_kind == agents.OWN and not agent_own:
				raise ValueError("your own user-agent: enter up to 300 letters, digits and signs, without accents")
			methods = [_string(form_method), _string(check_method)]
			for name in methods:
				if name and not re.fullmatch(r"[A-Za-z0-9][\w.-]{0,99}", name, re.A):
					raise ValueError(f"method {net.clean(name, 80)}: enter the id of one object, without a path")
			locations = _string(locations)
			if locations:
				self._location_files(locations)
			mail_host, mail_from = _string(mail_host), _string(mail_from)
			if mail_host and self._mail_object(mail_host) is None:
				raise ValueError("MailHost: there is no such object in this folder or above it")
			if mail_host or mail_from:
				try:
					mail_from = mails.parse_address(mail_from)
				except net.SiteError as exc:
					raise ValueError(f"sender of the emails: {exc}") from None
			domains = []
			for line in _string(refused).splitlines():
				if line.strip():
					try:
						domains.append(_refused(line.strip()))
					except ValueError as exc:
						raise ValueError(f"refused site {net.clean(line, 80)}: {exc}") from None
		except ValueError as exc:
			return self._settings_form(REQUEST, error=str(exc))
		for name, value in numbers.items():
			setattr(self, name, value)
		self.form_method, self.check_method = methods
		self.locations = locations
		self.mail_host, self.mail_from = mail_host, mail_from
		self.agent_kind, self.agent_own = agent_kind, agent_own
		self.title, self.contact, self.refused = _string(title), contact, tuple(dict.fromkeys(domains))
		return self._settings_form(REQUEST, message="Settings saved.")

	@security.protected(view_management_screens)
	@zpublish
	def manage_about(self, REQUEST):
		"""Version, author and licence."""
		return self._page(
			"_about_page", REQUEST, "About", version=about.version(), author=about.AUTHOR, copyright=about.COPYRIGHT,
			license_name=about.LICENSE_NAME, license_text=about.license_text(),
		)


InitializeClass(ManagementPages)
