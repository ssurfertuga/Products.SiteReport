"""What the report says about simulated sites."""

import json
import ssl
import unittest
import unittest.mock

import sites
from Products.SiteReport import net
from Products.SiteReport import page
from Products.SiteReport import report
from Products.SiteReport import servers
from Products.SiteReport import tls

HOST = "site.example"


def to_https(request):
	return sites.answer("", "301 Moved Permanently", [f"Location: https://{HOST}/"])


class Base(unittest.TestCase):
	@classmethod
	def setUpClass(cls):
		cls.authority = sites.Authority()

	def check(self, https=None, http=to_https, context=None, seconds=20, dns=None, records=None, registries=None, folder="", settings=None, link="", earlier=None, quic=None, **options):
		secure = plain = None
		if https is not None:
			secure = sites.Server(https if callable(https) else lambda request: https, context or self.authority.server_context(**options))
			self.addCleanup(secure.close)
		if http is not None:
			plain = sites.Server(http if callable(http) else lambda request: http)
			self.addCleanup(plain.close)
		result = report.new(HOST)
		with sites.internet(plain, secure, self.authority, dns, records, registries, quic):
			report.run(HOST, {"seconds": seconds, "agent": "Tester", "locations": folder, **(settings or {})}, result.update, link, earlier)
		return result

	def rows(self, result, section):
		return {r["name"]: r for s in result["sections"] if s["id"] == section for r in s["rows"]}


class Reports(Base):
	def test_good_site(self):
		result = self.check(sites.answer(
			'<!doctype html><html lang="en"><title>Fish &amp; chips</title><meta name="description" content="Good fish">',
			headers=["Strict-Transport-Security: max-age=31536000", "Server: nginx", "Via: waitress", "X-Powered-By: Zope (www.zope.dev), Python (www.python.org)"],
		))
		self.assertEqual((result["state"], result["error"]), (report.DONE, ""))
		rows = self.rows(result, "overview")
		self.assertEqual([rows[n]["value"] for n in ("Title", "Description", "Language")], ["Fish & chips", "Good fish", "en"])
		rows = self.rows(result, "servers")
		self.assertEqual(rows["From the visitor inwards"]["value"], "nginx → waitress → Zope → Python")
		self.assertEqual({rows[n]["certainty"] for n in ("Web server or proxy", "Application server", "Application", "Language")}, {"stated"})
		rows = self.rows(result, "encryption")
		self.assertEqual(rows["Trusted"]["value"], "yes")
		self.assertIn("Test Root", rows["Trusted"]["source"])
		self.assertEqual(rows["Current versions"]["value"], "TLS 1.3 and TLS 1.2")
		self.assertEqual(rows["Outdated versions"]["value"], "refused")
		self.assertEqual([rows[n]["rating"] for n in ("Unencrypted address", "Only encrypted (HSTS)", "Connection")], ["good"] * 3)
		self.assertEqual([r["name"] for s in result["sections"] if s["id"] == "chain" for r in s["rows"]], ["Site", "Intermediate", "Root"])
		self.assertEqual([a["status"] for a in result["answers"]], ["301 Moved Permanently", "200 OK"])

	def test_raw_values_are_limited(self):
		headers = [f"X-{n}: {'x' * 1900}" for n in range(90)]
		result = self.check(sites.answer(headers=["Set-Cookie: session=very-secret=1; Secure"] + headers))
		self.assertLess(len(json.dumps(result)), 60000)
		self.assertIn(("Set-Cookie", "session=…; Secure"), result["answers"][-1]["headers"])
		self.assertEqual(result["answers"][-1]["headers"][-1], ("…", "more headers were left out"))
		self.assertNotIn("very-secret", json.dumps(result))

	def test_certificate_problems(self):
		for options, text in (
			({"days": -1}, "expired"), ({"own": True}, "signed by the site itself"), ({"names": ["other.example"]}, "another name"), ({"chain": False}, "intermediate certificate"),
		):
			with self.subTest(options=options):
				rows = self.rows(self.check(sites.answer(), **options), "encryption")
				self.assertIn(text, rows["Trusted"]["value"])
				self.assertEqual(rows["Trusted"]["rating"], "problem")

	def test_dropped_connections_are_tried_again(self):
		handshake, seen = tls._handshake, []

		def dropping(drops):
			def shake(host, addresses, context, budget):
				if context.verify_mode == ssl.CERT_REQUIRED:
					seen.append(1)
					if len(seen) <= drops:
						raise ConnectionResetError
				return handshake(host, addresses, context, budget)
			return unittest.mock.patch.object(tls, "_handshake", shake)

		with dropping(1):
			self.assertEqual(self.rows(self.check(sites.answer()), "encryption")["Trusted"]["value"], "yes")
		seen.clear()
		with dropping(9):
			row = self.rows(self.check(sites.answer()), "encryption")["Trusted"]
		self.assertEqual((row["value"], row["source"]), ("not checked", "the checked connection failed: closed by the server"))

	def test_no_list_of_issuers(self):
		with unittest.mock.patch.object(tls, "has_trust_store", return_value=False):
			row = self.rows(self.check(sites.answer(), own=True), "encryption")["Trusted"]
		self.assertEqual((row["value"], row["source"]), ("not checked", "this server has no list of recognised issuers"))

	def test_certificate_ends_soon(self):
		rows = self.rows(self.check(sites.answer(), days=5), "certificate")
		self.assertEqual(rows["Valid"]["rating"], "improve")
		self.assertIn("4 days left", rows["Valid"]["value"])

	def test_old_versions(self):
		rows = self.rows(self.check(sites.answer(), least=ssl.TLSVersion.TLSv1, most=ssl.TLSVersion.TLSv1_2), "encryption")
		self.assertEqual(rows["Outdated versions"]["value"], "TLS 1.1 and TLS 1.0 still accepted")
		self.assertEqual((rows["Current versions"]["value"], rows["Current versions"]["rating"]), ("TLS 1.2", "improve"))

	def test_without_encryption(self):
		result = self.check(None, sites.answer("<title>Old</title>"))
		self.assertEqual(result["state"], report.DONE)
		self.assertEqual(self.rows(result, "overview")["Title"]["value"], "Old")
		rows = self.rows(result, "encryption")
		self.assertEqual((rows["Encryption"]["rating"], rows["Unencrypted address"]["rating"]), ("problem", "problem"))

	def test_unreachable(self):
		result = self.check(None, None)
		self.assertEqual((result["state"], result["sections"]), (report.FAILED, []))
		self.assertIn("refused", result["error"])

	def test_private(self):
		result = self.check(sites.answer(), dns={HOST: ["192.168.0.1"]})
		self.assertEqual(result["state"], report.FAILED)
		self.assertIn("not on the public internet", result["error"])

	def test_unexpected_errors_stay_inside(self):
		with self.assertLogs("SiteReport", "ERROR"), unittest.mock.patch.object(page, "read", side_effect=KeyError("secret detail")):
			result = self.check(sites.answer())
		self.assertEqual(result["state"], report.FAILED)
		self.assertNotIn("secret", result["error"])

	def test_time_is_limited(self):
		result = self.check(lambda request: sites.slowly(sites.answer()), seconds=1)
		self.assertLess(result["seconds"], 4)

	def test_all_rows_are_text(self):
		for section in self.check(sites.answer())["sections"]:
			for row in section["rows"]:
				self.assertEqual({type(v) for v in row.values()}, {str}, row)


class FakeAnswer:
	def __init__(self, **headers):
		self.headers = [(k.replace("_", "-"), v) for k, vs in headers.items() for v in ([vs] if isinstance(vs, str) else vs)]

	all = net.Answer.all
	header = net.Answer.header


def chain(links=(), generator="", **headers):
	return servers.analyse(FakeAnswer(**headers), page.Page(links=links, generator=generator))


class Servers(unittest.TestCase):
	def labels(self, found):
		return [f.label() for f in found.ordered()]

	def test_chains(self):
		for found, labels in (
			(chain(Server="Apache/2.4.52 (Ubuntu) OpenSSL/3.0.2 PHP/8.1.2", Set_Cookie="PHPSESSID=x"), ["Apache 2.4.52", "PHP 8.1.2", "Ubuntu", "OpenSSL 3.0.2"]),
			(chain(Server="cloudflare", CF_RAY="1", links=["/wp-content/a.css"]), ["Cloudflare", "WordPress", "PHP"]),
			(chain(Server="Microsoft-IIS/10.0", X_Powered_By="ASP.NET"), ["Microsoft IIS 10.0", "ASP.NET", ".NET"]),
			(chain(Server="nginx", generator="Plone 6 - https://plone.org"), ["nginx", "Plone", "Zope", "Python"]),
			(chain(Server="gunicorn"), ["Gunicorn", "Python"]), (chain(Via="1.1 varnish (Varnish/7.1)"), ["Varnish"]),
			(chain(Server="MyOwnServer/3.2"), ["MyOwnServer 3.2"]), (chain(), []), (chain(Server="", Via=" ,(", X_Powered_By="((("), []),
		):
			self.assertEqual(self.labels(found), labels)

	def test_certainty(self):
		found = chain(Server="nginx", Set_Cookie=["JSESSIONID=1", "other=JSESSIONID"]).found
		self.assertEqual((found["nginx"].certainty, found["Java"].certainty), ("stated", "likely"))
		self.assertEqual(chain(X_Powered_By="PHP/8.3.1", Set_Cookie="PHPSESSID=x").found["PHP"].certainty, "stated")

	def test_cookie_values_never_appear(self):
		for finding in chain(Set_Cookie="PHPSESSID=very-secret").found.values():
			self.assertNotIn("secret", finding.source)


class Pages(unittest.TestCase):
	def read(self, body, kind="text/html"):
		answer = FakeAnswer(Content_Type=kind)
		answer.body = body if isinstance(body, bytes) else body.encode()
		return page.read(answer)

	def test_odd_pages(self):
		self.assertEqual(self.read("<svg><title>Icon</title></svg><title>Page\n title</title>").title, "Page title")
		self.assertEqual(self.read("{}", "application/json").title, "")
		self.assertEqual(self.read("<title>é</title>".encode("latin-1"), "text/html; charset=iso-8859-1").title, "é")
		self.assertEqual(self.read("<title>a</title>", "text/html; charset=zip").title, "a")
		for body in ("<" * 100000, "<!--" * 50000, "<a " * 100000, "<![CDATA[" * 20000, "&#x110000;<title>", "\x00" * 1000):
			self.read(body)


class Certificates(unittest.TestCase):
	def test_broken_fields_dont_stop_the_report(self):
		self.assertEqual(tls._certificates([b"nonsense", b""]), [])
