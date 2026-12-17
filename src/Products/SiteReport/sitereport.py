"""The Site Report object: settings, and the methods to use from DTML."""

import copy
import functools
import hashlib
import hmac
import html
import logging
import math
import re
import secrets
import time
from urllib.parse import parse_qsl
from urllib.parse import urlencode
from urllib.parse import urlsplit

from AccessControl import ClassSecurityInfo
from AccessControl import getSecurityManager
from AccessControl.class_init import InitializeClass
from Acquisition import aq_base
from Acquisition import aq_inner
from Acquisition import aq_parent
from App.special_dtml import DTMLFile
from OFS.SimpleItem import SimpleItem
from zExceptions import Forbidden
from zExceptions import NotFound
from ZODB.POSException import ConflictError
from ZPublisher import zpublish

from Products.SiteReport import agents
from Products.SiteReport import jobs
from Products.SiteReport import mails
from Products.SiteReport import net
from Products.SiteReport import pdf
from Products.SiteReport import permissions
from Products.SiteReport import report as reports
from Products.SiteReport import store
from Products.SiteReport.zmi import ManagementPages

KEY, ADDRESS, AGAIN, FOLLOW = "site_report", "site_report_address", "site_report_again", "site_report_follow"        # names in the website's addresses and forms
SEND, TO, CONTENT = "site_report_send", "site_report_to", "site_report_content"        # the form for an email
MAIL, SENT, SITE = "site_report_mail", "site_report_sent", "site_report_site"          # addresses: show that form, say that it was sent, and the site of a report in an email
PART = "site_report_part"                                                              # address: only the site of an entered link was checked; its token, for following it
FILE = "site_report_pdf"                                                               # address: the report as a PDF file, in place of the page
OWN_NAMES = (KEY, MAIL, SENT, SITE, PART, FILE)
RELOAD_SECONDS = 2
LIMITS = {                                                  # setting: (least, most)
	"workers": (1, 8), "seconds": (5, 120), "keep": (1, 1440), "most": (10, 1000), "queue": (1, 100), "stored": (0, 100000), "per_visitor": (1, 1000), "per_hour": (1, 10000), "again_after": (0, 1440), "mails_per_visitor": (1, 1000), "mails_per_hour": (1, 10000),
	"pdfs_per_visitor": (0, 1000), "pdfs_per_hour": (1, 10000),
}

manage_addSiteReportForm = DTMLFile("www/add", globals())


@zpublish(methods="POST")
def manage_addSiteReport(self, id="sitereport", title="", REQUEST=None, own_page=""):
	"""Add a Site Report to this folder."""
	made = SiteReport(id, title)
	made.own_page = bool(own_page)
	self._setObject(id, made)
	if REQUEST is not None:
		REQUEST.RESPONSE.redirect(f"{self.absolute_url()}/manage_main")
	return id


class SiteReport(ManagementPages, SimpleItem):
	"""Checks other websites and presents the reports, in the ZMI and on the website it is placed in."""

	meta_type = "Site Report"
	zmi_icon = "fas fa-clipboard-check"
	security = ClassSecurityInfo()
	security.declareObjectProtected(permissions.VIEW)
	security.setPermissionDefault(permissions.VIEW, ("Anonymous", "Manager"))

	title = ""
	own_page = False             # whether the address of the object itself shows a page with form and report
	workers = 2                  # checks at the same time
	seconds = 25                 # most time for one report
	keep = 60                    # minutes a report stays in memory; then it moves into this object
	most = 200                   # reports in memory
	stored = 1000                # reports in this object, without those moved by hand
	_saved = None
	queue = 20                   # checks that may wait
	per_visitor = 10             # checks per hour of one visitor of the website
	per_hour = 200               # checks per hour of all visitors together
	again_after = 5              # minutes until a visitor may check the same site again; 0: not offered
	follow_links = True          # whether visitors may have an entered link opened; in the ZMI it is always possible
	mail_host = ""               # id of the MailHost for reports by email; empty: visitors can't send any
	mail_from = ""               # their sender
	mails_per_visitor = 5        # emails per hour of one visitor
	mails_per_hour = 50          # emails per hour of all visitors together
	pdfs_per_visitor = 10        # PDF files per hour of one visitor; 0: not offered on the website
	pdfs_per_hour = 100          # PDF files per hour of all visitors together
	pdf_font = ""                # a TrueType font for PDF files, for letters the built-in one doesn't have
	known = ""                   # the administrator's list of known names; empty: that of known.DEFAULT, also when it changes with a new version
	exempt = ()                  # domains that are never called phishing sites
	lists = ()                   # ids of the public lists of phishing sites (lists.SOURCES); empty: nothing is downloaded
	own_lists = ()               # addresses of more lists
	lists_folder = ""            # folder on this computer for the copies of the lists
	refused = ()                 # domains, addresses and networks that are never checked
	locations = ""               # folder on this computer with the DB-IP Lite files
	form_method = ""             # method of the website: HTML added to the form, for example a captcha
	check_method = ""            # method of the website: says whether a visitor's check may start
	agent_kind = agents.NEUTRAL  # the name sent to the checked sites (User-Agent)
	agent_own = ""
	contact = ""                 # added to the neutral name

	manage_options = (
		{"label": "Check", "action": "manage_check"},
		{"label": "Reports", "action": "manage_reports"},
		{"label": "Settings", "action": "manage_settings"},
	) + SimpleItem.manage_options + (
		{"label": "About", "action": "manage_about"},
	)

	_public_form = DTMLFile("www/public_form", globals())
	_public_mail = DTMLFile("www/public_mail", globals())
	_public_page = DTMLFile("www/public_page", globals())
	_public_result = DTMLFile("www/public_result", globals())
	_public_style = DTMLFile("www/public_style", globals())

	def __init__(self, id, title=""):
		self.id = id
		self.title = title
		self._renew_identity()

	security.declarePrivate("_renew_identity", "manage_afterClone", "_runner", "_settings", "_start", "_form_token", "_check_form", "saved_reports", "_find", "_call", "_addition", "_allow", "_mail_object", "_mailing", "_pdf_answer", "_file_for_page")

	def _renew_identity(self):
		self._identity = secrets.token_hex(16)
		self._form_key = secrets.token_bytes(32)

	def manage_afterClone(self, item):
		self._renew_identity()

	def _runner(self):
		return jobs.runner(self._identity)

	def _settings(self):
		return {**{name: getattr(self, name) for name in LIMITS}, "agent": agents.name(self.agent_kind, self.agent_own, self.contact), "locations": self.locations, "refused": self.refused, "known": self.known, "exempt": self.exempt, "lists": self.lists, "own_lists": self.own_lists, "lists_folder": self.lists_folder}

	def _start(self, address, visitor=None, again=False, follow=False):
		"""The key of the report; net.SiteError or jobs.Busy when there will be none. follow: report on the site the entered link leads to."""
		host, link = net.parse_entry(address)
		net.Refusals(self.refused).check(host)          # the threads check again, with the addresses
		save = find = None
		if self._p_jar is not None and self._p_oid is not None:
			save, find = (functools.partial(work, self._p_jar.db(), self._p_oid) for work in (store.save, store.newest))          # nothing of this request: they are used in other threads
		if follow and not link:
			link = f"//{net.origin('https', host).removeprefix('https://')}/"
		return self._runner().start(host, self._settings(), visitor, again, save, find, link if follow else "")

	def saved_reports(self, create=False):
		"""The store of the reports in this object; None while there are none."""
		if self._saved is None and create:
			self._saved = store.ReportStore()
		return self._saved

	def _call(self, name, REQUEST):
		"""The result of a method of the website, found like any other object from the folder of this one, with the rights of the visitor."""
		folder = aq_parent(aq_inner(self))
		method = folder.restrictedTraverse(name)
		return method(folder, REQUEST) if getattr(method, "isDocTemp", False) else method()

	def _addition(self, REQUEST):
		"""HTML of the website for the form. Without it the form still works; the question before a check decides."""
		if not self.form_method:
			return ""
		try:
			return str(self._call(self.form_method, REQUEST))
		except ConflictError:
			raise
		except Exception:
			logging.getLogger("SiteReport").exception("the method %s failed", self.form_method)
			return ""

	def _allow(self, REQUEST):
		"""Ask the website's own method, if one is set. Only the answer ok lets the check start; any error refuses it."""
		if not self.check_method:
			return
		try:
			answer = self._call(self.check_method, REQUEST)
		except ConflictError:
			raise
		except Exception:
			logging.getLogger("SiteReport").exception("the method %s failed", self.check_method)
			answer = None
		if answer is True or isinstance(answer, str) and answer.strip() == "ok":
			return
		message = net.clean(answer, 200) if isinstance(answer, str) else ""
		raise net.Refused(message or "please confirm that you are not a robot, and try again")

	def _mail_object(self, name):
		"""The MailHost with this id, in the folder of this object or above; None if there is none."""
		found = getattr(aq_parent(aq_inner(self)), name, None) if name else None
		return found if callable(getattr(aq_base(found), "send", None)) else None

	def _mailing(self, REQUEST):
		"""The key of the report the visitor wants to send; empty when the page shows the usual form."""
		key = REQUEST.form.get(SEND) if REQUEST.get("REQUEST_METHOD", "") == "POST" else REQUEST.form.get(MAIL) and REQUEST.form.get(KEY)
		if not key or not self.mail_host or not self.mail_from:
			return ""
		found = self._find(key)
		return key if found is not None and found["state"] == reports.DONE else ""

	def _find(self, key):
		"""The whole report, from memory or from this object; None if there is none."""
		found = self._runner().get(key, self._settings())
		return self._saved.get(key) if found is None and self._saved is not None else found

	def _form_token(self):
		user = getSecurityManager().getUser()
		who = "/".join(aq_parent(aq_inner(user)).getPhysicalPath()) if aq_parent(aq_inner(user)) is not None else ""
		return hmac.new(self._form_key, f"{who}:{user.getId()}".encode(), hashlib.sha256).hexdigest()

	def _check_form(self, REQUEST):
		given = REQUEST.form.get("_authenticator", "")
		if not isinstance(given, str) or not hmac.compare_digest(given.encode("utf-8", "replace"), self._form_token().encode()):
			raise Forbidden("missing or wrong form token: reload the page and try again")

	# For DTML. None of these can be called by address: they have no docstring and no @zpublish.

	security.declareProtected(permissions.VIEW, "start", "send", "report", "section", "form_html", "result_html", "report_html")

	def start(self, address, REQUEST, again=False, follow=False):
		# The key of a new or saved report. follow: open the entered link, follow its redirects and report on the last site. again: a new check, when the settings offer that and the last one is old enough. Only for a form sent by POST: links and search engines can't start checks.
		if REQUEST.get("REQUEST_METHOD", "") != "POST":
			raise Forbidden("a check is started by sending the form")
		if follow and not self.follow_links:
			raise net.SiteError("this website doesn't follow links")
		net.parse_host(address)                 # a typing mistake must not use up a captcha
		self._allow(REQUEST)
		return self._start(address, visitor=REQUEST.getClientAddr() or "unknown", again=bool(again and self.again_after), follow=bool(follow))

	def send(self, key, address, REQUEST, complete=False):
		# Send a finished report to one mail address: a link, or everything as plain text. Only for a form sent by POST.
		if REQUEST.get("REQUEST_METHOD", "") != "POST":
			raise Forbidden("an email is sent by sending the form")
		mailhost, found = self._mail_object(self.mail_host), self.report(key)
		if mailhost is None or not self.mail_from:
			raise net.SiteError("this website doesn't send emails")
		if found is None or found["state"] != reports.DONE:
			raise net.SiteError("this report is no longer available: please check the site again")
		recipient = mails.parse_address(address)
		self._allow(REQUEST)
		mark = hmac.new(self._form_key, recipient.lower().encode(), hashlib.sha256).digest()          # the address itself isn't kept
		self._runner().count_mail(REQUEST.getClientAddr() or "unknown", mark, self._settings())
		page = REQUEST["ACTUAL_URL"]
		link = page + _query(REQUEST, key, {SITE: found["host"]})
		try:
			mailhost.send(mails.compose(found, mails.COMPLETE if complete else mails.LINK, link, urlsplit(page).hostname, self.mail_from, recipient), mto=recipient, mfrom=self.mail_from)
		except ConflictError:
			raise
		except Exception:
			logging.getLogger("SiteReport").exception("the email could not be handed to %s", self.mail_host)
			raise net.SiteError("the email could not be sent: please try again later") from None

	def report(self, key):
		# The report as plain values, or None. Without the headers and DNS records: those are for the ZMI.
		found = self._find(key)
		return None if found is None else copy.deepcopy({k: v for k, v in found.items() if k not in ("answers", "records")})

	def section(self, key, name):
		# The rows of one section, for dtml-in. Empty while it isn't there.
		found = self.report(key)
		return next((s["rows"] for s in found["sections"] if s["id"] == name), []) if found else []

	def report_html(self, REQUEST):
		# Form, progress and report, for one line of DTML.
		error = ""
		if REQUEST.get("REQUEST_METHOD", "") == "POST" and SEND in REQUEST.form:
			key = REQUEST.form[SEND]
			try:
				self.send(key, REQUEST.form.get(TO, ""), REQUEST, complete=REQUEST.form.get(CONTENT) == mails.COMPLETE)
			except (net.SiteError, jobs.Busy) as exc:
				return self._form(REQUEST, str(exc)) + self._result(REQUEST, key)
			REQUEST.RESPONSE.redirect(_query(REQUEST, key, {SENT: "1"}), status=303)
			return ""
		if REQUEST.get("REQUEST_METHOD", "") == "POST" and (ADDRESS in REQUEST.form or AGAIN in REQUEST.form or FOLLOW in REQUEST.form):
			old = self.report(REQUEST.form.get(AGAIN, ""))          # the button of a report: its site counts, not what is in the field
			try:
				if FOLLOW in REQUEST.form:          # the button of a report on the site of a link
					link = self._runner().link(REQUEST.form[FOLLOW])
					if not link and self.follow_links:
						raise net.SiteError("this link is no longer in memory: please enter it again")
					key, more = self.start(link, REQUEST, follow=True), {}
				else:
					address = old["host"] if old else REQUEST.form.get(ADDRESS, "")
					key = self.start(address, REQUEST, again=old is not None)
					link = net.parse_entry(address)[1]
					more = {PART: self._runner().keep_link(link) if self.follow_links else "1"} if link else {}
			except (net.SiteError, jobs.Busy) as exc:
				error = str(exc)
			else:
				REQUEST.RESPONSE.redirect(_query(REQUEST, key, more), status=303)
				return ""
		return self._form(REQUEST, error) + ("" if error else self.result_html(REQUEST))

	def __browser_default__(self, REQUEST):
		# Zope asks this when somebody opens the address of the object itself. Without a page of its own, Zope looks for index_html as usual.
		return self, ("sitereport_html",) if self.own_page else ()

	@security.protected(permissions.VIEW)
	@zpublish
	def sitereport_html(self, REQUEST):
		"""A complete page with the form and the report."""
		if not self.own_page:
			raise NotFound("this object has no page of its own")
		REQUEST.RESPONSE.setBase(None)
		return self._public_page(self, REQUEST, sitereport_data={
			"p_title": self.title or "Site report", "p_styles": f"{self.absolute_url_path()}/sitereport_css", "p_report": self.report_html(REQUEST),
		})

	def form_html(self, REQUEST):
		return self._form(REQUEST, "")

	security.declarePrivate("_form", "_result")

	def _form(self, REQUEST, error):
		sending = self._mailing(REQUEST)
		if sending:
			to = REQUEST.form.get(TO, "")
			return self._public_mail(self, REQUEST, sitereport_data={
				"f_extra": self._addition(REQUEST), "f_error": error, "m_key": sending, "m_action": _query(REQUEST, sending, {MAIL: "1"}), "m_back": _query(REQUEST, sending),
				"m_to": net.clean(to, 254) if isinstance(to, str) else "", "m_complete": REQUEST.form.get(CONTENT) == mails.COMPLETE,
			})
		start = ""
		given = REQUEST.form.get(ADDRESS, "") if error else ""
		if not error:
			found = self.report(REQUEST.form.get(KEY, ""))
			given = found["host"] if found else ""
			if found is None and _site_of_link(REQUEST):
				given, start = _site_of_link(REQUEST), "captcha" if self.form_method else "now"
		return self._public_form(self, REQUEST, sitereport_data={
			"f_extra": self._addition(REQUEST), "f_action": _query(REQUEST, ""), "f_name": ADDRESS, "f_value": net.clean(given, 200) if isinstance(given, str) else "", "f_error": error, "f_start": start,
		})

	@security.protected(permissions.VIEW)
	@zpublish
	def sitereport_css(self, REQUEST=None):
		"""An optional style sheet for the report. It takes over colours and fonts of the website."""
		if REQUEST is not None:
			REQUEST.RESPONSE.setHeader("Content-Type", "text/css; charset=utf-8")
			REQUEST.RESPONSE.setHeader("Cache-Control", "public, max-age=3600")
		return self._public_style(self, REQUEST).strip() + "\n"

	@security.protected(permissions.VIEW)
	@zpublish
	def sitereport_pdf(self, REQUEST, key=""):
		"""A finished report as a PDF file. It is made for each request and not kept."""
		found = self.report(key)
		if found is None or found["state"] != reports.DONE or not self.pdfs_per_visitor or not pdf.available():
			raise NotFound("there is no PDF file of this report")
		try:
			self._runner().count_pdf(REQUEST.getClientAddr() or "unknown", self._settings())
		except jobs.Busy as exc:
			REQUEST.RESPONSE.setStatus(429)
			REQUEST.RESPONSE.setHeader("Content-Type", "text/plain; charset=utf-8")
			REQUEST.RESPONSE.setHeader("X-Robots-Tag", "noindex")
			return str(exc)
		return self._pdf_answer(found, REQUEST)

	def _pdf_answer(self, found, REQUEST):
		try:
			data = pdf.make(found, self.pdf_font)
		except Exception:
			if not self.pdf_font:
				raise
			logging.getLogger("SiteReport").exception("the font %s can't be used for the PDF file", self.pdf_font)
			data = pdf.make(found)
		name = re.sub(r"[^a-z0-9.-]", "-", found["host"])
		for header, value in (
			("Content-Type", "application/pdf"), ("Content-Disposition", f'attachment; filename="site-report-{name}-{time.strftime("%Y-%m-%d", time.gmtime(found["created"]))}.pdf"'),
			("X-Robots-Tag", "noindex"), ("Cache-Control", "private, no-store"), ("X-Content-Type-Options", "nosniff"),
		):
			REQUEST.RESPONSE.setHeader(header, value)
		return data

	def _file_for_page(self, key, REQUEST):
		"""Answer with the PDF file in place of the page that is being made, so that the address of this object needn't be open to visitors. An error for the page, or ''."""
		found = self.report(key)
		if found is None or found["state"] != reports.DONE or not self.pdfs_per_visitor or not pdf.available():
			return ""
		try:
			self._runner().count_pdf(REQUEST.getClientAddr() or "unknown", self._settings())
		except jobs.Busy as exc:
			REQUEST.RESPONSE.setStatus(429)
			return f'<p class="sitereport-error" role="alert">{html.escape(str(exc))}</p>'
		REQUEST.RESPONSE.setBody(self._pdf_answer(found, REQUEST), lock=True)          # what the page returns later is then ignored
		return ""

	def result_html(self, REQUEST):
		key = REQUEST.form.get(KEY, "")
		error = self._file_for_page(key, REQUEST) if FILE in REQUEST.form and REQUEST.get("REQUEST_METHOD", "") == "GET" else ""
		return error + self._result(REQUEST, key)

	def _result(self, REQUEST, key):
		if not key:
			return ""
		REQUEST.RESPONSE.setHeader("X-Robots-Tag", "noindex")
		found = self.report(key)
		if found is not None and found["state"] in (reports.WAITING, reports.RUNNING):
			REQUEST.RESPONSE.setHeader("Refresh", str(RELOAD_SECONDS))
			REQUEST.RESPONSE.setHeader("Cache-Control", "no-store")
		data = {**present(found), "r_again": "", "r_wait": 0, "r_from": "", "r_from_stamp": "", "r_mail": "", "r_sent": found is not None and SENT in REQUEST.form, "r_new": found is None and bool(_site_of_link(REQUEST)), "r_pdf": "", "r_part": False, "r_follow": ""}
		sending = self._mailing(REQUEST)          # then the form of the button Check again is not on the page
		if not sending and self.mail_host and self.mail_from and found is not None and found["state"] == reports.DONE:
			data["r_mail"] = _query(REQUEST, key, {MAIL: "1"})
		if not sending and PART in REQUEST.form and found is not None:
			token = REQUEST.form[PART]
			data.update(r_part=True, r_follow=token if self.follow_links and self._runner().link(token) else "")
		if found is not None and found["state"] == reports.DONE and self.pdfs_per_visitor and pdf.available():
			data["r_pdf"] = _query(REQUEST, key, {FILE: "1"})
		if not sending and self.again_after and found is not None and found["state"] == reports.DONE:
			possible = found["created"] + self.again_after * 60
			data.update(r_again=key, r_wait=max(0, math.ceil(possible - time.time())), r_from=time.strftime("%H:%M UTC", time.gmtime(math.ceil(possible / 60) * 60)), r_from_stamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(possible)))
		return self._public_result(self, REQUEST, sitereport_data=data)


def _site_of_link(REQUEST):
	"""The site that the link of an email names, for when its report is gone; empty if there is none, or a wrong one."""
	if KEY not in REQUEST.form:
		return ""
	try:
		return net.parse_host(REQUEST.form.get(SITE, ""))
	except net.SiteError:
		return ""


def _query(REQUEST, key, more=()):
	"""The current page with another report: other parts of the address, such as a language, are kept."""
	pairs = [(k, v) for k, v in parse_qsl(REQUEST.get("QUERY_STRING", ""), keep_blank_values=True) if k not in OWN_NAMES]
	return "?" + urlencode(pairs + ([(KEY, key)] if key else []) + list(dict(more).items()))


def present(found):
	"""A report as the mapping the pages use."""
	if found is None:
		return {"r_gone": True, "r_busy": False, "r_error": "", "r_name": "", "r_sections": [], "r_problems": [], "r_seconds": "", "r_time": "", "r_stamp": "", "r_counts": [], "r_credit": "", "r_credit_url": ""}
	rows = [(s, r) for s in found["sections"] for r in s["rows"]]
	checked = time.gmtime(found.get("created") or found["started"])
	count = {rating: sum(r["rating"] == rating for _s, r in rows) for rating in (reports.PROBLEM, reports.IMPROVE, reports.GOOD)}
	credit = found.get("credit") or {"text": "", "url": ""}
	return {
		"r_credit": credit["text"], "r_credit_url": credit["url"],
		"r_gone": False, "r_busy": found["state"] in (reports.WAITING, reports.RUNNING), "r_error": found["error"], "r_name": found["name"],
		"r_seconds": found["seconds"], "r_time": time.strftime("%Y-%m-%d %H:%M UTC", checked), "r_stamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", checked),
		"r_counts": [{"n_rating": rating, "n_number": number} for rating, number in count.items()] if rows else [],
		"r_problems": [{"b_section": s["id"], "b_name": r["name"], "b_value": r["value"]} for s, r in rows if r["rating"] == reports.PROBLEM],
		"r_sections": [
			{"s_id": s["id"], "s_title": s["title"], "s_rows": [{f"w_{k}": v for k, v in r.items()} for r in s["rows"]]} for s in found["sections"]
		],
	}


InitializeClass(SiteReport)
