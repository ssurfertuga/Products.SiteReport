"""The object in Zope: pages, forms, permissions, and the methods for DTML."""

import html
import contextlib
import io
import pathlib
import re
import tempfile
import time
import unittest
from unittest import mock
from urllib.parse import urlencode

from OFS.SimpleItem import SimpleItem
from Testing import ZopeTestCase

from Products.SiteReport import agents
from Products.SiteReport import jobs
from Products.SiteReport import known
from Products.SiteReport import lists
from Products.SiteReport import locations
from Products.SiteReport import net
from Products.SiteReport import pdf
from Products.SiteReport import report
from Products.SiteReport import sitereport

for name in ("SiteReport", "PythonScripts", "PageTemplates", "OFSP"):
	ZopeTestCase.installProduct(name, quiet=1)

AUTH = f"{ZopeTestCase.user_name}:{ZopeTestCase.user_password}"
HOSTILE = '"><script>alert(1)</script>'
PAGES = ("manage_check", "manage_reports", "manage_settings", "manage_about")


def setUpModule():
	from Testing.ZopeTestCase import layer
	layer.ZopeLite.setUp()


class MailHost(SimpleItem):
	"""Only remembers the messages."""
	sent = []

	def send(self, message, mto=None, mfrom=None):
		self.sent.append((message, mto, mfrom))


class Base(ZopeTestCase.FunctionalTestCase):
	def afterSetUp(self):
		self.setRoles(["Manager"])
		self.folder.manage_addProduct["SiteReport"].manage_addSiteReport("sitereport", "Test")
		self.s = self.folder.sitereport
		self.url = "/" + self.s.absolute_url(1)
		self.folder.addDTMLMethod("page", "", '<dtml-var expr="sitereport.report_html(REQUEST)">')
		self.page = "/" + self.folder.absolute_url(1) + "/page"
		self.hosts, self.links = [], []

		def run(host, settings, publish, link="", earlier=None):
			self.hosts.append(host)
			self.links.append(link)
			rows = [report.row(HOSTILE, HOSTILE, report.PROBLEM, HOSTILE, "stated", HOSTILE)]
			publish({
				"state": report.DONE, "sections": [report.section("overview", "Overview", rows)], "seconds": 1.5,
				"answers": [{"url": "https://site.example/" + HOSTILE, "status": "200 OK", "address": "192.0.2.1", "headers": [("X-Secret", HOSTILE)]}],
				"records": [{"name": HOSTILE, "type": "TXT", "answer": "X-Record " + HOSTILE}],
			})

		patch = mock.patch.object(report, "run", run)
		patch.start()
		self.addCleanup(patch.stop)

	def get(self, url, auth=AUTH, **query):
		return self.publish(url + ("?" + urlencode(query) if query else ""), basic=auth)

	def post(self, url, auth=AUTH, **form):
		body = urlencode(form, doseq=True).encode()
		return self.publish(url, basic=auth, request_method="POST", stdin=io.BytesIO(body), env={"CONTENT_TYPE": "application/x-www-form-urlencoded", "CONTENT_LENGTH": str(len(body))})

	def token(self):
		return re.search(r'name="_authenticator" value="(\w+)"', self.get(self.url + "/manage_check").getBody().decode()).group(1)

	def settings(self, **changes):
		return {"_authenticator": self.token(), **{n: getattr(self.s, n) for n in sitereport.LIMITS}, "title": "T", "follow_links": "1", **changes}

	def finished(self, key):
		end = time.monotonic() + 5
		while (self.s.report(key) or {"state": report.DONE})["state"] != report.DONE:
			self.assertLess(time.monotonic(), end)
			time.sleep(0.01)


class ManagementPages(Base):
	def test_pages(self):
		for name in PAGES:
			response = self.get(f"{self.url}/{name}")
			self.assertEqual(response.getStatus(), 200, name)
			self.assertIn("About", response.getBody().decode())

	def test_pages_need_permission(self):
		self.setRoles([])
		for auth in (None, AUTH):
			for name in PAGES:
				self.assertEqual(self.get(f"{self.url}/{name}", auth).getStatus(), 401, name)
			for name in ("manage_startCheck", "manage_editSettings", "manage_saveReports", "manage_removeReports", "manage_removeAllReports"):
				self.assertEqual(self.post(f"{self.url}/{name}", auth, address="site.example").getStatus(), 401, name)

	def test_check(self):
		response = self.post(self.url + "/manage_startCheck", _authenticator=self.token(), address="https://site.example/page")
		self.assertEqual(response.getStatus(), 303)
		key = response.getHeader("location").split("key=")[1].split("&")[0]
		self.finished(key)
		body = self.get(self.url + "/manage_check", key=key).getBody().decode()
		self.assertIn("X-Secret", body)
		self.assertIn("X-Record", body)
		self.assertNotIn(HOSTILE, body)
		self.assertIn(html.escape(HOSTILE), body)
		self.assertIn("site.example", self.get(self.url + "/manage_reports").getBody().decode())
		self.post(self.url + "/manage_removeReports", **{"_authenticator": self.token(), "keys:list": key})
		self.assertIsNone(self.s.report(key))

	def test_forms_need_the_token_and_post(self):
		for name in ("manage_startCheck", "manage_editSettings", "manage_saveReports", "manage_removeReports", "manage_removeAllReports"):
			self.assertEqual(self.post(f"{self.url}/{name}", address="site.example").getStatus(), 403)
			self.assertNotEqual(self.get(f"{self.url}/{name}", address="site.example", _authenticator=self.token()).getStatus(), 303)
		self.assertEqual(self.hosts, [])

	def test_refused_addresses(self):
		for address in ("localhost", "127.0.0.1", HOSTILE, "http://example.org:8080"):
			response = self.post(self.url + "/manage_startCheck", _authenticator=self.token(), address=address)
			self.assertEqual(response.getStatus(), 200)
			self.assertIn("alert-danger", response.getBody().decode())
			self.assertNotIn(HOSTILE, response.getBody().decode())
		self.assertEqual(self.hosts, [])

	def test_settings(self):
		self.post(self.url + "/manage_editSettings", **self.settings(seconds=30, refused="Example.org\n\nwww.other.example\n203.0.113.9/24\n2001:DB8::1", contact="https://site.example/contact"))
		self.assertEqual((self.s.seconds, self.s.refused, self.s.contact), (30, ("example.org", "www.other.example", "203.0.113.0/24", "2001:db8::1"), "https://site.example/contact"))
		self.assertEqual(self.s._settings()["agent"], "Mozilla/5.0 (compatible; SiteReport; +https://site.example/contact)")
		for bad in ({"seconds": "0"}, {"again_after": "-1"}, {"workers": "99"}, {"keep": "x"}, {"contact": "a\r\nX: y"}, {"contact": "(x)"}, {"contact": "a;b"}, {"agent_kind": "x"}, {"check_method": "../acl_users"}, {"form_method": "_secret"}, {"form_method": "a/b"}, {"agent_kind": "own"}, {"agent_kind": "own", "agent_own": "a\r\nX: y"}, {"agent_kind": "own", "agent_own": "\u00e9"}, {"agent_kind": "own", "agent_own": "x" * 301}, {"refused": "not a name"}, {"refused": "192.0.2.0/33"}):
			body = self.post(self.url + "/manage_editSettings", **self.settings(**bad)).getBody().decode()
			self.assertIn("alert-danger", body, bad)
		for name in ("sub.example.org", "example.org"):
			with self.assertRaises(net.Refused):
				self.s._start(name)
		self.s._start("notexample.org")

	def test_settings_for_phishing_and_pdf(self):
		folder = tempfile.mkdtemp(prefix="sitereport-")
		default = self.s._settings()["known"]
		body = self.get(self.url + "/manage_settings").getBody().decode()
		self.assertIn("paypal: paypal.com", body)
		with mock.patch.object(lists, "renew") as renew:
			self.post(self.url + "/manage_editSettings", **self.settings(known=known.DEFAULT, exempt="Good.example\n"))
			self.assertEqual((default, self.s.known, self.s.exempt, renew.called), ("", "", ("good.example",), False))
			self.post(self.url + "/manage_editSettings", **self.settings(known="acme: acme.example", own_lists="https://lists.example/a.txt", lists_folder=folder, pdfs_per_visitor=0, **{"lists:list": ["certpl", "nonsense"]}))
			self.assertEqual((self.s.known, self.s.lists, self.s.own_lists, self.s.lists_folder, self.s.pdfs_per_visitor), ("acme: acme.example", ("certpl",), ("https://lists.example/a.txt",), folder, 0))
			self.assertEqual(len(renew.call_args[0][1]), 2)
			self.assertIn("no copy yet", self.get(self.url + "/manage_settings").getBody().decode())
			for bad in ({"known": "acme"}, {"exempt": "a b"}, {"own_lists": "http://lists.example/a", "lists_folder": folder}, {"own_lists": "https://lists.example/a"}, {"lists_folder": "relative"}, {"lists_folder": folder + "/none"}, {"own_lists": "https://127.0.0.1/a", "lists_folder": folder}, {"pdf_font": __file__}, {"pdf_font": "x.ttf"}, {"pdfs_per_visitor": "-1"}):
				self.assertIn("alert-danger", self.post(self.url + "/manage_editSettings", **self.settings(**bad)).getBody().decode(), bad)

	def test_link_in_the_zmi(self):
		response = self.post(self.url + "/manage_startCheck", _authenticator=self.token(), address="https://site.example/secret-page")
		location = response.getHeader("location")
		self.assertNotIn("secret-page", location)
		token = location.split("part=")[1]
		key = location.split("key=")[1].split("&")[0]
		self.finished(key)
		body = self.get(self.url + "/manage_check", key=key, part=token).getBody().decode()
		self.assertIn("Where does this link lead?", body)
		self.assertNotIn("secret-page", body)
		response = self.post(self.url + "/manage_startCheck", _authenticator=self.token(), follow=token)
		self.assertEqual(response.getStatus(), 303)
		self.finished(response.getHeader("location").split("key=")[1])
		self.assertEqual(self.links, ["", "https://site.example/secret-page"])
		self.assertIn("no longer in memory", self.post(self.url + "/manage_startCheck", _authenticator=self.token(), follow="x").getBody().decode())
		self.assertNotIn("part=", self.post(self.url + "/manage_startCheck", _authenticator=self.token(), address="site.example").getHeader("location"))

	@unittest.skipUnless(pdf.available(), "reportlab is not installed")
	def test_pdf_in_the_zmi(self):
		key, = self.start("site.example")
		self.s.pdfs_per_visitor = 0
		self.assertIn("manage_pdf?key=", self.get(self.url + "/manage_check", key=key).getBody().decode())
		response = self.get(self.url + "/manage_pdf", key=key)
		self.assertTrue(response.getBody().startswith(b"%PDF-"))
		self.assertEqual(self.get(self.url + "/manage_pdf", None, key=key).getStatus(), 401)
		self.assertEqual(self.get(self.url + "/manage_pdf", key="x").getStatus(), 404)

	def start(self, *hosts):
		keys = [self.s._start(host) for host in hosts]
		for key in keys:
			self.finished(key)
		return keys

	def places(self):
		"""{site: where its report is}, from the page."""
		body = self.get(self.url + "/manage_reports").getBody().decode()
		rows = re.findall(r"<tr>.*?</tr>", body.split("<tbody>")[1].split("</tbody>")[0], re.S) if "<tbody>" in body else []
		return {re.search(r"<a [^>]*>([^<]*)<", row).group(1): re.findall(r"<td>([^<]*)</td>", row)[-1] for row in rows}

	def test_reports_move_by_hand(self):
		one, two = self.start("one.example", "two.example")
		self.assertEqual(self.places(), {"one.example": "memory", "two.example": "memory"})
		self.post(self.url + "/manage_saveReports", **{"_authenticator": self.token(), "keys:list": [one, "unknown"]})
		self.assertEqual(self.places(), {"one.example": "object, kept", "two.example": "memory"})
		self.assertEqual([r["name"] for r in self.s._runner()._reports.values()], ["two.example"])
		self.assertIn(html.escape(HOSTILE), self.get(self.page, None, site_report=one).getBody().decode())
		body = self.get(self.url + "/manage_check", key=one).getBody().decode()
		self.assertIn("X-Secret", body)
		self.assertNotIn(HOSTILE, body)
		self.assertEqual(self.s._start("one.example"), one)                     # still not checked again
		self.post(self.url + "/manage_removeReports", **{"_authenticator": self.token(), "keys:list": [one, two]})
		self.assertEqual(self.places(), {})
		self.assertNotEqual(self.s._start("one.example"), one)

	def test_running_reports_dont_move(self):
		key, = self.start("one.example")
		self.s._runner()._publish(key, {"state": report.RUNNING})
		self.post(self.url + "/manage_saveReports", **{"_authenticator": self.token(), "keys:list": key})
		self.assertEqual(self.places(), {"one.example": "memory"})

	def test_delete_all(self):
		keys = self.start("one.example", "two.example")
		self.post(self.url + "/manage_saveReports", **{"_authenticator": self.token(), "keys:list": keys[0]})
		self.assertIn("Delete all reports (2)", self.get(self.url + "/manage_reports").getBody().decode())
		response = self.post(self.url + "/manage_removeAllReports", _authenticator=self.token())
		self.assertTrue(response.getHeader("location").endswith("/manage_reports?confirm=all#confirm"))
		self.assertEqual(len(self.places()), 2)                                 # only asked
		self.assertIn("Yes, delete all", self.get(self.url + "/manage_reports", confirm="all").getBody().decode())
		self.assertNotIn("Yes, delete all", self.get(self.url + "/manage_reports").getBody().decode())
		self.post(self.url + "/manage_removeAllReports", _authenticator=self.token(), confirmed="yes")
		self.assertEqual((self.places(), [self.s.report(k) for k in keys]), ({}, [None, None]))

	def test_no_browser_popups(self):
		for file in (pathlib.Path(sitereport.__file__).parent / "www").glob("*.dtml"):
			self.assertNotRegex(file.read_text(), r"confirm\(|alert\(|prompt\(|\srequired\b", file.name)

	def test_pages_of_the_list(self):
		self.s.saved_reports(create=True).add([(f"k{n}", {**report.new(f"s{n}.example"), "created": float(n)}) for n in range(230)], 1000)
		self.assertEqual(len(self.places()), 100)
		for page, first in (("1", "s229.example"), ("3", "s29.example"), ("99", "s29.example"), ("x", "s229.example")):
			self.assertIn(f">{first}</a>", self.get(self.url + "/manage_reports", page=page).getBody().decode().split("</tr>")[1], page)

	def test_folder_with_location_files(self):
		from test_locations import CITY
		from test_locations import write

		with tempfile.TemporaryDirectory() as folder:
			for path, message in (("relative", "beginning with /"), ("/does/not/exist", "may not read it"), (folder, "no DB-IP Lite file")):
				self.assertIn(message, self.post(self.url + "/manage_editSettings", **self.settings(locations=path)).getBody().decode())
				self.assertEqual(self.s.locations, "")
			write(folder + "/x.mmdb", "DBIP-City-Lite", {"93.184.215.14": CITY})
			self.assertIn("In use: City (December 2026).", self.post(self.url + "/manage_editSettings", **self.settings(locations=folder)).getBody().decode())
			self.assertEqual(self.s._settings()["locations"], folder)
		self.assertIn("Not in use", self.get(self.url + "/manage_settings").getBody().decode())

	def test_credit(self):
		key = self.s._start("site.example")
		self.finished(key)
		link = '<a href="https://db-ip.com" target="_blank" rel="noopener">IP Geolocation by DB-IP</a>'
		for credit, shown in ((None, False), (locations.CREDIT, True)):
			self.s._runner()._publish(key, {"credit": credit})
			for body in (self.get(self.page, None, site_report=key), self.get(self.url + "/manage_check", key=key)):
				self.assertEqual(link in body.getBody().decode(), shown)

	def test_name_sent_to_the_sites(self):
		agent = lambda: self.s._settings()["agent"]
		self.assertEqual(agent(), "Mozilla/5.0 (compatible; SiteReport)")
		for choice, start in (("firefox-linux", "Mozilla/5.0 (X11; Linux x86_64; rv:"), ("own", "My checker"), ("neutral", "Mozilla/5.0 (compatible; SiteReport; +me@site.example)")):
			self.post(self.url + "/manage_editSettings", **self.settings(agent_kind=choice, agent_own="My checker", contact="me@site.example"))
			self.assertTrue(agent().startswith(start), agent())
			body = self.get(self.url + "/manage_settings").getBody().decode()
			self.assertRegex(body, f'value="{choice}" selected')
			self.assertEqual((self.s.agent_own, "My checker" in body), ("My checker", True) if choice == "own" else ("", False))
		self.assertEqual(len(re.findall(r'<option value="[\w-]+" selected>', body)), 1)
		for _label, text in agents.BROWSERS.values():
			self.assertRegex(text, r"^Mozilla/5\.0 \([ -~]+$")

	def test_a_copy_has_its_own_reports(self):
		self.folder.manage_pasteObjects(self.folder.manage_copyObjects(["sitereport"]))
		self.assertNotEqual(self.folder.copy_of_sitereport._identity, self.s._identity)


class Website(Base):
	def test_whole_way(self):
		response = self.get(self.page, None)
		body = response.getBody().decode()
		self.assertIn('name="site_report_address"', body)
		self.assertNotIn("Refresh", response.headers)
		response = self.post(self.page + "?lang=pt", None, site_report_address="site.example")
		self.assertEqual(response.getStatus(), 303)
		location = response.getHeader("location")
		self.assertIn("?lang=pt&site_report=", location)
		key = location.split("site_report=")[1]
		self.finished(key)
		response = self.get(self.page, None, site_report=key)
		body = response.getBody().decode()
		self.assertEqual(response.getHeader("x-robots-tag"), "noindex")
		self.assertIn(html.escape(HOSTILE), body)
		self.assertNotIn(HOSTILE, body)
		self.assertNotIn("X-Secret", body)
		self.assertNotIn("X-Record", body)

	def test_running_reports_reload(self):
		key = self.s._start("site.example")
		self.finished(key)
		jobs.runner(self.s._identity)._publish(key, {"state": report.RUNNING})
		self.assertEqual(self.get(self.page, None, site_report=key).getHeader("refresh"), "2")

	def test_links_start_nothing(self):
		self.get(self.page, None, site_report_address="site.example")
		self.assertEqual(self.hosts, [])

	def test_errors(self):
		for address in ("localhost", HOSTILE, ""):
			body = self.post(self.page, None, site_report_address=address).getBody().decode()
			self.assertIn('role="alert"', body)
			self.assertNotIn(HOSTILE, body)
		self.assertIn("no longer available", self.get(self.page, None, site_report=HOSTILE).getBody().decode())

	def test_visitor_limit(self):
		self.s.per_visitor = 1
		self.assertEqual(self.post(self.page, None, site_report_address="one.example").getStatus(), 303)
		self.assertIn("please try again later", self.post(self.page, None, site_report_address="two.example").getBody().decode())

	def test_check_again(self):
		self.assertEqual(self.s.again_after, 5)
		self.s.again_after = 0
		key = self.s._start("site.example")
		self.finished(key)
		self.assertNotIn("site_report_again", self.get(self.page, None, site_report=key).getBody().decode())
		self.assertTrue(self.post(self.page, None, site_report_again=key).getHeader("location").endswith(key))          # not offered: the saved report
		self.s.again_after = 5
		body = self.get(self.page, None, site_report=key).getBody().decode()
		self.assertRegex(body, r'form="sitereport-form" name="site_report_again" value="%s" disabled data-wait="(300|29\d)"' % re.escape(key))
		self.assertIn("possible from", body)
		self.assertTrue(self.post(self.page, None, site_report_again=key).getHeader("location").endswith(key))          # too early
		self.assertEqual(self.hosts, ["site.example"])
		self.s._runner()._publish(key, {"created": time.time() - 301})
		body = self.get(self.page, None, site_report=key).getBody().decode()
		self.assertIn(f'value="{key}">Check again', body)
		self.assertNotIn("possible from", body)
		response = self.post(self.page, None, site_report_again=key, site_report_address="other.example")          # the report counts, not the field
		new = response.getHeader("location").split("site_report=")[1]
		self.assertNotEqual(new, key)
		self.finished(new)
		self.assertEqual(self.hosts, ["site.example"] * 2)
		self.assertIsNotNone(self.s.report(key))
		self.assertIn('role="alert"', self.post(self.page, None, site_report_again="gone").getBody().decode())

	def test_check_again_asks_and_counts(self):
		self.s.again_after, self.s.per_visitor, self.s.check_method = 5, 1, "answer"
		self.folder.addDTMLMethod("answer", "", "<dtml-var expr=\"REQUEST.form.get('sum', 'wrong sum')\">")
		key = self.s._start("site.example")
		self.finished(key)
		self.s._runner()._publish(key, {"created": time.time() - 301})
		self.assertIn("wrong sum", self.post(self.page, None, site_report_again=key).getBody().decode())
		self.assertEqual(self.post(self.page, None, site_report_again=key, sum="ok").getStatus(), 303)
		self.assertIn("please try again later", self.post(self.page, None, site_report_address="two.example", sum="ok").getBody().decode())

	def mailing(self):
		"""Switch emails on, with a MailHost that only remembers; a finished report. Returns the key and the messages."""
		sent = MailHost.sent = []
		self.folder._setObject("mailer", MailHost())
		self.s.mail_host, self.s.mail_from = "mailer", "reports@site.example"
		key = self.s._start("site.example")
		self.finished(key)
		return key, sent

	def test_page_of_its_own(self):
		self.folder.addDTMLMethod("index_html", "", "page of the folder")
		self.assertEqual(self.get(self.url, None).getBody(), b"page of the folder")          # as for any object without a page
		self.assertEqual(self.get(self.url + "/sitereport_html", None).getStatus(), 404)
		self.post(self.url + "/manage_editSettings", **self.settings(own_page="1", title="<My> reports"))
		for address in (self.url, self.url + "/"):
			body = self.get(address, None).getBody().decode()
			self.assertIn("<h1>&lt;My&gt; reports</h1>", body)
			self.assertIn('name="site_report_address"', body)
			self.assertNotIn("<base", body)
		response = self.post(self.url, None, site_report_address="site.example")
		self.assertEqual(response.getStatus(), 303)
		key = response.getHeader("location").split("site_report=")[1]
		self.finished(key)
		body = self.get(self.url, None, site_report=key).getBody().decode()
		self.assertIn("Overview", body)
		self.assertNotIn(HOSTILE, body)
		self.mailing()
		self.post(self.url, None, site_report_send=key, site_report_to="me@other.example")
		self.assertIn(f"{self.url}?site_report={key}", MailHost.sent[0][0].get_content())
		self.s.manage_permission("SiteReport: View reports", ["Manager"])
		self.assertEqual(self.get(self.url, None).getStatus(), 401)
		self.post(self.url + "/manage_editSettings", **self.settings())
		self.assertFalse(self.s.own_page)

	def test_adding_with_a_page(self):
		add = "/" + self.folder.absolute_url(1) + "/manage_addProduct/SiteReport/"
		self.assertIn('name="own_page" value="1" checked', sitereport.manage_addSiteReportForm.read())
		self.post(add + "manage_addSiteReport", id="one", own_page="1")
		self.post(add + "manage_addSiteReport", id="two")
		self.assertEqual((self.folder.one.own_page, self.folder.two.own_page), (True, False))

	def test_link(self):
		response = self.post(self.page + "?lang=pt", None, site_report_address="https://site.example/secret-page")
		location = response.getHeader("location")
		self.assertRegex(location, r"^\?lang=pt&site_report=[\w-]+&site_report_part=[\w-]+$")
		token = location.split("=")[-1]
		key = location.split("site_report=")[1].split("&")[0]
		self.finished(key)
		body = self.get(self.page, None, site_report=key, site_report_part=token).getBody().decode()
		self.assertIn("Only the site site.example was checked, not the page you entered.", body)
		self.assertIn(f'name="site_report_follow" value="{token}"', body)
		self.assertNotIn("secret-page", body)
		self.assertNotIn("site_report_follow", self.get(self.page, None, site_report=key, site_report_part=HOSTILE).getBody().decode())
		self.assertNotIn("Only the site", self.get(self.page, None, site_report=key).getBody().decode())
		response = self.post(self.page, None, site_report_follow=token, site_report_address="")
		self.assertEqual(response.getStatus(), 303)
		self.finished(response.getHeader("location").split("site_report=")[1])
		self.assertEqual(self.links, ["", "https://site.example/secret-page"])
		self.assertIn("no longer in memory", self.post(self.page, None, site_report_follow="unknown").getBody().decode())
		self.s.per_visitor = 1
		self.assertIn("please try again later", self.post(self.page, None, site_report_follow=token).getBody().decode())

	def test_links_switched_off(self):
		token = self.s._runner().keep_link("https://site.example/a")
		self.assertIn('name="follow_links" value="1" checked', self.get(self.url + "/manage_settings").getBody().decode())
		self.post(self.url + "/manage_editSettings", **self.settings(follow_links=""))
		self.assertFalse(self.s.follow_links)
		response = self.post(self.page, None, site_report_address="https://site.example/secret-page")
		key = response.getHeader("location").split("site_report=")[1].split("&")[0]
		self.assertTrue(response.getHeader("location").endswith("&site_report_part=1"))
		self.assertEqual(len(self.s._runner()._links), 1)                      # the new one was not kept
		self.finished(key)
		for part in ("1", token):
			body = self.get(self.page, None, site_report=key, site_report_part=part).getBody().decode()
			self.assertIn("was checked, not the page you entered", body)
			self.assertNotIn("site_report_follow", body)
		for value in (token, "unknown"):
			self.assertIn("t follow links", self.post(self.page, None, site_report_follow=value).getBody().decode())
		self.assertEqual(self.links, [""])
		self.assertEqual(self.post(self.url + "/manage_startCheck", _authenticator=self.token(), follow=token).getStatus(), 303)          # the ZMI still can
		self.post(self.url + "/manage_editSettings", **self.settings())
		self.assertTrue(self.s.follow_links)

	def test_reports_of_links_are_not_shown_to_others(self):
		key = self.s._start("https://site.example/a", follow=True)
		self.finished(key)
		self.assertNotEqual(self.s._start("site.example"), key)

	@unittest.skipUnless(pdf.available(), "reportlab is not installed")
	def test_pdf(self):
		key = self.s._start("site.example")
		self.finished(key)
		query = html.unescape(re.search(r'href="([^"]*site_report_pdf[^"]*)"', self.get(self.page, None, lang="pt", site_report=key).getBody().decode()).group(1))
		self.assertEqual(query, f"?lang=pt&site_report={key}&site_report_pdf=1")
		address, method = self.page + query, "/" + self.s.absolute_url(1) + "/sitereport_pdf"
		response = self.get(address, None)
		self.assertEqual((response.getStatus(), response.getHeader("content-type"), response.getHeader("x-robots-tag")), (200, "application/pdf", "noindex"))
		self.assertRegex(response.getHeader("content-disposition"), r'^attachment; filename="site-report-site\.example-\d{4}-\d\d-\d\d\.pdf"$')
		self.assertTrue(response.getBody().startswith(b"%PDF-"))
		self.s.own_page = True
		self.assertTrue(self.get("/" + self.s.absolute_url(1) + query, None).getBody().startswith(b"%PDF-"))
		self.assertTrue(self.get(method, None, key=key).getBody().startswith(b"%PDF-"))
		self.assertEqual(self.get(method, None, key="unknown").getStatus(), 404)
		self.assertIn("no longer", self.get(self.page, None, site_report="unknown", site_report_pdf="1").getBody().decode())
		self.s.pdfs_per_visitor = 1
		response = self.get(address, None)
		self.assertEqual((response.getStatus(), response.getHeader("content-type").split(";")[0]), (429, "text/html"))
		self.assertIn("you have made many PDF files", response.getBody().decode())
		self.assertIn("Overview", response.getBody().decode())
		self.assertEqual(self.get(method, None, key=key).getStatus(), 429)
		self.s.pdfs_per_visitor = 0
		self.assertNotIn("site_report_pdf", self.get(self.page, None, site_report=key).getBody().decode())
		self.assertFalse(self.get(address, None).getBody().startswith(b"%PDF-"))
		self.assertEqual(self.get(method, None, key=key).getStatus(), 404)
		self.s.pdfs_per_visitor = 10
		with mock.patch.object(pdf, "reportlab", None):
			self.assertNotIn("site_report_pdf", self.get(self.page, None, site_report=key).getBody().decode())

	def test_email(self):
		key, sent = self.mailing()
		self.assertIn("Send by email", self.get(self.page, None, site_report=key).getBody().decode())
		body = self.get(self.page, None, site_report=key, site_report_mail="1").getBody().decode()
		self.assertIn('name="site_report_to"', body)
		self.assertNotIn('name="site_report_address"', body)
		self.assertNotIn("site_report_again", body)
		self.assertNotIn('id="sitereport-mail"', body)                                    # that is the part Mail of a report
		response = self.post(self.page + "?lang=pt&site_report_mail=1", None, site_report_send=key, site_report_to="Me@Other.example")
		self.assertEqual((response.getStatus(), response.getHeader("location")), (303, f"?lang=pt&site_report={key}&site_report_sent=1"))
		self.assertIn("on its way", self.get(self.page, None, site_report=key, site_report_sent="1").getBody().decode())
		message, to, sender = sent[0]
		self.assertEqual((to, sender, message["To"], message["From"]), ("Me@other.example", "reports@site.example", "Me@other.example", "reports@site.example"))
		text = message.get_content()
		self.assertIn(f"{self.page}?lang=pt&site_report={key}&site_report_site=site.example\n", text)
		self.assertNotIn("Overview", text)
		self.post(self.page, None, site_report_send=key, site_report_to="me@other.example", site_report_content="complete")
		text = sent[1][0].get_content()
		for part in ("Overview\n========", "First of all", "[problem]", "Advice:"):
			self.assertIn(part, text)
		self.assertNotIn("X-Secret", text)
		self.assertNotIn("X-Record", text)

	def test_email_refusals(self):
		key, sent = self.mailing()
		for to in ("", "x", "a@b", "a@other.example,b@other.example", "a@other.example\nBcc: b@other.example", '"a b"@other.example', "a@192.0.2.1", HOSTILE, "a" * 65 + "@other.example"):
			body = self.post(self.page, None, site_report_send=key, site_report_to=to).getBody().decode()
			self.assertIn("enter one valid email address", body, to)
			self.assertIn('name="site_report_to"', body)
			self.assertNotIn(HOSTILE, body)
		self.assertIn("no longer available", self.post(self.page, None, site_report_send="gone", site_report_to="a@other.example").getBody().decode())
		self.get(self.page, None, site_report_send=key, site_report_to="a@other.example")          # a link sends nothing
		self.s.check_method = "missing"
		with self.assertLogs("SiteReport", "ERROR"):
			self.assertIn("not a robot", self.post(self.page, None, site_report_send=key, site_report_to="a@other.example").getBody().decode())
		self.s.check_method = self.s.mail_host = ""
		self.assertNotIn("Send by email", self.get(self.page, None, site_report=key).getBody().decode())
		self.assertNotIn("site_report_to", self.get(self.page, None, site_report=key, site_report_mail="1").getBody().decode())
		self.assertIn("send emails", self.post(self.page, None, site_report_send=key, site_report_to="a@other.example").getBody().decode())
		self.assertEqual(sent, [])

	def test_email_limits(self):
		key, sent = self.mailing()
		send = lambda to: self.post(self.page, None, site_report_send=key, site_report_to=to).getBody().decode()
		for _number in range(3):
			send("a@other.example")
		self.assertIn("this address got several", send("A@other.example"))
		for number in range(2):
			send(f"b{number}@other.example")
		self.assertIn("you have sent many", send("c@other.example"))
		self.s.mails_per_hour = 5
		self.assertIn("limit of emails", send("c@other.example"))
		self.assertEqual(len(sent), 5)
		self.assertNotIn("other.example", repr(self.s._runner()._mails))

	def test_email_that_fails(self):
		key, _sent = self.mailing()
		with mock.patch.object(MailHost, "send", side_effect=OSError), self.assertLogs("SiteReport", "ERROR"):
			self.assertIn("could not be sent", self.post(self.page, None, site_report_send=key, site_report_to="a@other.example").getBody().decode())
		self.folder._delObject("mailer")
		self.assertIn("send emails", self.post(self.page, None, site_report_send=key, site_report_to="a@other.example").getBody().decode())

	def test_link_to_a_report_that_is_gone(self):
		body = self.get(self.page, None, site_report="gone", site_report_site="site.example").getBody().decode()
		self.assertIn('data-start="now"', body)
		self.assertIn("requestSubmit", body)
		self.assertIn("so a new one is made", body)
		self.folder.addDTMLMethod("captcha", "", "<b>captcha</b>")
		self.s.form_method = "captcha"
		self.assertIn('data-start="captcha"', self.get(self.page, None, site_report="gone", site_report_site="site.example").getBody().decode())
		self.s.form_method = ""
		self.assertNotIn("<script", self.get(self.page, None).getBody().decode())
		self.assertIn('value="site.example"', body)
		self.assertEqual(self.hosts, [])                                                # a link still starts nothing
		for site in (HOSTILE, "10.0.0.1"):
			body = self.get(self.page, None, site_report="gone", site_report_site=site).getBody().decode()
			self.assertNotIn("data-start", body)
			self.assertNotIn("so a new one is made", body)
			self.assertNotIn(HOSTILE, body)
		key = self.s._start("site.example")
		self.finished(key)
		self.assertNotIn("data-start", self.get(self.page, None, site_report=key, site_report_site="site.example").getBody().decode())

	def test_email_settings(self):
		self.mailing()
		for bad, message in (({"mail_host": "nothing"}, "no such object"), ({"mail_host": "page"}, "no such object"), ({"mail_host": "mailer"}, "sender of the emails"), ({"mail_host": "mailer", "mail_from": "x"}, "sender of the emails")):
			self.assertIn(message, self.post(self.url + "/manage_editSettings", **self.settings(**bad)).getBody().decode())
		self.assertIn("Settings saved.", self.post(self.url + "/manage_editSettings", **self.settings(mail_host="mailer", mail_from="r@site.example")).getBody().decode())
		self.assertEqual((self.s.mail_host, self.s.mail_from), ("mailer", "r@site.example"))

	def test_question_before_a_check(self):
		self.folder.addDTMLMethod("captcha", "", '<input type="hidden" name="captcha" value="<dtml-var expr="1+1">">')
		self.folder.addDTMLMethod("solved", "", "<dtml-if expr=\"REQUEST.form.get('captcha') == '2'\">ok<dtml-else>the <b>sum</b> is wrong</dtml-if>")
		self.s.form_method, self.s.check_method = "captcha", "solved"
		self.assertIn('<input type="hidden" name="captcha" value="2">', self.get(self.page, None).getBody().decode())
		body = self.post(self.page, None, site_report_address="site.example", captcha="3").getBody().decode()
		self.assertIn("the &lt;b&gt;sum&lt;/b&gt; is wrong", body)
		self.assertEqual(self.hosts, [])
		response = self.post(self.page, None, site_report_address="site.example", captcha="2")
		self.assertEqual(response.getStatus(), 303)
		self.finished(response.getHeader("location").split("site_report=")[1])
		self.finished(self.s._start("zmi.example"))                              # the ZMI isn't asked

	def test_question_refuses_when_in_doubt(self):
		self.folder.addDTMLMethod("empty", "", "")
		self.folder.addDTMLMethod("broken", "", "<dtml-var nothing_here>")
		self.folder.addDTMLMethod("hidden", "", "ok")
		self.folder.hidden.manage_permission("View", ["Manager"])
		self.folder.manage_addProduct["PythonScripts"].manage_addPythonScript("answer")
		for name, code in (("missing", None), ("empty", None), ("broken", None), ("hidden", None), ("answer", "return 1"), ("answer", "return 'OK'"), ("answer", "return None")):
			if code:
				self.folder.answer.write(code)
			self.s.form_method = self.s.check_method = name
			with self.subTest(name=name, code=code), contextlib.suppress(AssertionError) if name in ("empty", "answer") else self.assertLogs("SiteReport", "ERROR"):
				response = self.post(self.page, None, site_report_address="site.example")
			self.assertEqual((response.getStatus(), self.hosts), (200, []), name)
			self.assertIn('role="alert"', response.getBody().decode())
		self.folder.answer.write("return True")
		self.assertEqual(self.post(self.page, None, site_report_address="site.example").getStatus(), 303)

	def test_style_sheet(self):
		response = self.get(self.url + "/sitereport_css", None)
		self.assertEqual((response.getStatus(), response.getHeader("content-type")), (200, "text/css; charset=utf-8"))
		self.assertTrue(response.getBody().startswith(b".sitereport"))

	def test_summary(self):
		key = self.s._start("site.example")
		self.finished(key)
		body = self.get(self.page, None, site_report=key).getBody().decode()
		for part in ('href="#sitereport-overview"', 'id="sitereport-overview"', "First of all", "Checked on"):
			self.assertIn(part, body)
		self.assertNotIn(HOSTILE, body)

	def test_methods_are_not_published(self):
		key = self.s._start("site.example")
		self.finished(key)
		for name in ("start?address=x.example", "send?address=a@x.example&key=" + key, "report?key=" + key, "section?name=overview&key=" + key, "report_html", "form_html", "result_html", "_settings", "saved_reports"):
			self.assertIn(self.get(f"{self.url}/{name}").getStatus(), (401, 403, 404), name)
		self.assertNotEqual(self.post(self.url + "/start", None, address="x.example").getStatus(), 200)
		self.assertEqual(self.hosts, ["site.example"])

	def test_own_layout(self):
		self.folder.addDTMLMethod("own", "", "<dtml-in expr=\"sitereport.section(REQUEST.form['k'], 'overview')\" mapping><b><dtml-var value html_quote></b></dtml-in>")
		key = self.s._start("site.example")
		self.finished(key)
		self.assertEqual(self.get(self.page.replace("/page", "/own"), None, k=key).getBody().decode(), f"<b>{html.escape(HOSTILE)}</b>")

	def test_website_can_be_switched_off(self):
		self.s.manage_permission("SiteReport: View reports", ["Manager"])
		self.assertEqual(self.get(self.page, None).getStatus(), 401)
		self.assertEqual(self.get(self.url + "/manage_check").getStatus(), 200)

	def test_changing_the_result_changes_nothing(self):
		key = self.s._start("site.example")
		self.finished(key)
		self.s.report(key)["sections"].clear()
		self.assertTrue(self.s.report(key)["sections"])
