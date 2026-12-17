"""Following a link, sites that refuse automatic checks, the key exchange, HTTP/3, and the comparison with an earlier report."""

import copy
import os
import socket
import ssl
import threading

import sites
from test_report import HOST
from test_report import Base

from Products.SiteReport import changes
from Products.SiteReport import http3
from Products.SiteReport import net
from Products.SiteReport import quantum
from Products.SiteReport import report

CHALLENGE = sites.answer("<title>Just a moment...</title>", "403 Forbidden", ["cf-mitigated: challenge"])


class Entries(Base):
	def test_entries(self):
		for text, host, link in (
			("site.example", HOST, ""), ("https://site.example/", HOST, ""), ("https://site.example", HOST, ""), ("site.example/a?b=c#d", HOST, "//site.example/a?b=c"),
			("http://site.example/a", HOST, "http://site.example/a"), ("https://site.example/?x", HOST, "https://site.example/?x"),
		):
			with self.subTest(text):
				self.assertEqual(net.parse_entry(text), (host, link))

	def test_defuse(self):
		for text, safe in (("https://a.example/x", "https[:]//a[.]example/x"), ("www.one.example, b.example", "www[.]one[.]example, b[.]example"), ("robots.txt 1.2 TLS 1.3", "robots.txt 1.2 TLS 1.3"), ("evil\u3002example", "evil[.]example")):
			self.assertEqual(net.defuse(text), safe)


class Links(Base):
	def test_link_to_another_site(self):
		def reply(request):
			if b"Host: short.example" in request:
				return sites.answer("", "301 Moved Permanently", ["Location: https://site.example/secret-code-123"])
			return sites.answer('<!doctype html><title>Here</title><form action="https://collect.example/"><input type="password"></form>' if b"GET /secret" in request else "<!doctype html><title>Start</title>")

		result = self.check(reply, http=None, names=["site.example", "short.example"], link="https://short.example/AbC")
		self.assertEqual((result["state"], result["host"], result["link"]), (report.DONE, HOST, ["short.example", HOST]))
		self.assertEqual([s["id"] for s in result["sections"]][:3], ["warnings", "link", "overview"])
		self.assertEqual(self.rows(result, "link")["Way"]["value"], "short.example → site.example")
		self.assertEqual(self.rows(result, "warnings")["Link"]["value"], "the link to short.example leads to another site")
		self.assertIn("collect.example", self.rows(result, "warnings")["Forms"]["value"])
		self.assertEqual(self.rows(result, "overview")["Title"]["value"], "Start")
		for secret in ("secret-code", "AbC"):
			self.assertNotIn(secret, repr(result))

	def test_names_written_in_other_ways(self):
		for location, host in (("https://site.example./x", HOST), ("https://SITE.example/x", HOST), ("https://me:secret@site.example/x", HOST), ("https://p\u0430ypal.example/x", "xn--pypal-4ve.example")):
			def reply(request, location=location):
				return sites.answer("", "302 Found", ["Location: " + location.encode().decode("latin-1")]) if b"Host: short.example" in request else sites.answer("<!doctype html><title>T</title>")

			with self.subTest(location):
				result = self.check(reply, http=None, names=["short.example", HOST, "xn--pypal-4ve.example"], link="https://short.example/a")
				self.assertEqual((result["state"], result["host"]), (report.DONE, host))
				self.assertNotIn("secret", repr(result))
		self.assertEqual(self.rows(result, "warnings")["Known name"]["value"], "looks like \u201cpaypal\u201d, but is written differently")

	def test_forms_with_strange_addresses(self):
		for action in ("https://[x", "//[", "http://a:99999/", "javascript:x", "https://" + "a" * 5000):
			result = self.check(sites.answer(f'<!doctype html><title>T</title><form action="{action}"><input type="password"></form>'), http=None)
			self.assertEqual(result["state"], report.DONE, action)

	def test_ends(self):
		for body, name, expected in (
			('<meta http-equiv="refresh" content="0; url=https://third.example/x">', "Further", "sends visitors on to third.example"), ('<script>window.location.href = "https://x.example"</script>', "Further", "by a script"),
		):
			result = self.check(sites.answer(f"<!doctype html><title>T</title>{body}"), http=None, link="https://site.example/a")
			self.assertIn(expected, self.rows(result, "link")[name]["value"])
		result = self.check(CHALLENGE, http=None, link="https://site.example/a")
		self.assertIn(net.REFUSES, self.rows(result, "link")["End of the way"]["value"])

	def test_links_that_go_nowhere(self):
		result = self.check(None, http=None, link="https://site.example/a")
		self.assertEqual(result["state"], report.FAILED)
		self.assertIn("the link could not be opened", result["error"])
		result = self.check(sites.answer("", "302 Found", ["Location: http://127.0.0.1/admin"]), http=None, link="https://site.example/a")
		self.assertIn("could not be opened", self.rows(result, "link")["End of the way"]["value"])

	def test_without_a_scheme_http_is_tried_too(self):
		result = self.check(None, http=sites.answer("<!doctype html><title>Plain</title>"), link="//site.example/a")
		self.assertEqual((result["state"], result["link"]), (report.DONE, [HOST]))


class Refusing(Base):
	def test_sites_that_refuse(self):
		for answer, rating in ((CHALLENGE, "info"), (sites.answer("", "429 Too Many Requests"), "info"), (sites.answer("", "403 Forbidden"), "problem")):
			result = self.check(answer, http=None)
			overview = self.rows(result, "overview")
			self.assertEqual(overview["Answer"]["rating"], rating)
			for part, name in (("overview", "Title"), ("security", "Contact for security (security.txt)"), ("sharing", "robots.txt"), ("sharing", "Sitemap")):
				found = self.rows(result, part)[name]
				self.assertEqual((found["value"], found["rating"], found["source"]), ("could not be checked", "info", net.REFUSES), name)

	def test_missing_files(self):
		def reply(request):
			return sites.answer("<!doctype html><title>T</title>") if b"GET / " in request else sites.answer("", "404 Not Found")

		result = self.check(reply, http=None)
		self.assertEqual(self.rows(result, "sharing")["robots.txt"]["value"], "none")
		self.assertEqual(self.rows(result, "security")["Contact for security (security.txt)"]["value"], "none")

	def test_hsts_of_180_days(self):
		for seconds, rating in ((15552000, "good"), (15551999, "improve")):
			result = self.check(sites.answer(headers=[f"Strict-Transport-Security: max-age={seconds}"]))
			self.assertEqual(self.rows(result, "encryption")["Only encrypted (HSTS)"]["rating"], rating)


class KeyExchange(Base):
	def test_server(self):
		for curve, expected in ((None, ssl.OPENSSL_VERSION_INFO >= (3, 5)), ("prime256v1", False)):
			context = self.authority.server_context()
			if curve:
				context.set_ecdh_curve(curve)
			result = self.check(sites.answer(), context=context)
			self.assertEqual(self.rows(result, "encryption")["Post-quantum key exchange"]["rating"], "good" if expected else "info")

	def test_broken_answers(self):
		for data in (b"", b"\x16", b"\x16\x03\x03\x00\x05\x02\x00\x00\x01\x00", b"\x16\x03\x03\x00\x64\x02" + b"\xff" * 99):
			self.assertIsNone(quantum.chosen_group(data))


class Http3(Base):
	def quic(self, reply):
		sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
		sock.bind(("127.0.0.1", 0))
		self.addCleanup(sock.close)

		def serve():
			while True:
				try:
					data, sender = sock.recvfrom(2048)
				except OSError:
					return
				target, source = data[6:14], data[15:23]
				self.assertEqual(len(data), 1200)
				sock.sendto(reply(target, source), sender)

		threading.Thread(target=serve, daemon=True).start()
		return sock.getsockname()[1]

	def test_ways_of_knowing(self):
		port = self.quic(lambda target, source: b"\x80" + bytes(4) + b"\x08" + source + b"\x08" + target + b"\x00\x00\x00\x01")
		header, dns = ['Alt-Svc: h3=":443"; ma=86400'], {"site.example HTTPS": ['1 . alpn="h3,h2"']}
		for headers, records, quic, value, rating in (
			(header, {}, port, "announced, and it answers on UDP port 443", "good"), ((), dns, port, "announced, and it answers on UDP port 443", "good"),
			(header, dns, None, "announced, but there was no answer to our question", "info"), ((), {}, port, "answers on UDP port 443, but the site doesn't announce it", "info"), ((), {}, None, "not found", "info"),
		):
			found = self.rows(self.check(sites.answer(headers=headers), records=records, quic=quic), "technology")["HTTP/3"]
			self.assertEqual((found["value"], found["rating"]), (value, rating))

	def test_foreign_packets_are_no_answer(self):
		target, source = os.urandom(8), os.urandom(8)
		good = b"\x80" + bytes(4) + b"\x08" + source + b"\x08" + target + b"\x00\x00\x00\x01"
		self.assertTrue(http3.is_answer(good, target, source))
		for data in (b"", good[:20], b"\x00" + good[1:], good[:1] + b"\x00\x00\x00\x01" + good[5:], good.replace(source, target)):
			self.assertFalse(http3.is_answer(data, target, source))


class Changes(Base):
	def test_changes(self):
		first = self.check(sites.answer("<!doctype html><title>Old</title>"))
		first["created"] = 1.8e9
		same = self.check(sites.answer("<!doctype html><title>Old</title>"), earlier=lambda host: first)
		self.assertEqual([r["value"] for r in self.rows(same, changes.ID).values()], ["none"])
		self.assertEqual([s["title"] for s in same["sections"]][1], "Changes since 2027-01-15 08:00 UTC")
		new = self.check(sites.answer("<!doctype html><title>New</title>", headers=["Strict-Transport-Security: max-age=31536000"]), earlier=lambda host: first)
		rows = self.rows(new, changes.ID)
		self.assertEqual(sorted(rows), ["Encryption (SSL/TLS): Only encrypted (HSTS)", "Overview: Title"])
		self.assertEqual((rows["Overview: Title"]["value"], rows["Overview: Title"]["source"]), ("New", "before: Old"))
		self.assertNotIn(changes.ID, [s["id"] for s in self.check(sites.answer(), earlier=lambda host: None)["sections"]])

	def test_reports_with_other_texts_are_not_compared(self):
		first = self.check(sites.answer("<!doctype html><title>Old</title>"))
		first["created"] = 1.8e9
		del first["texts"]                                                    # made before 1.1.0
		self.assertNotIn(changes.ID, [s["id"] for s in self.check(sites.answer(), earlier=lambda host: first)["sections"]])

	def test_unknown_values_are_no_change(self):
		first = self.check(sites.answer("<!doctype html><title>Old</title>"))
		first["created"] = 1.8e9
		rows = self.rows(self.check(CHALLENGE, earlier=lambda host: first), changes.ID)
		self.assertNotIn("Overview: Title", rows)
		later = copy.deepcopy(first)
		for s in later["sections"]:
			for r in s["rows"]:
				if r["name"] == "Valid":
					r["value"] = r["value"].rsplit(",", 1)[0] + ", 3 days left"
		self.assertEqual([r["value"] for r in changes.changes(first, later["sections"])["rows"]], ["none"])
