"""Reaching other sites: what is refused, and the limits."""

import gzip
import time
import unittest

import sites
from Products.SiteReport import net


class Names(unittest.TestCase):
	def test_accepted(self):
		for text, host in (
			("example.org", "example.org"), (" https://Example.org/some/page?x=1#y ", "example.org"), ("http://www.example.org:80/", "www.example.org"),
			("https://example.org:443", "example.org"), ("example.org.", "example.org"), ("bücher.example", "xn--bcher-kva.example"), ("a_b.example.org", "a_b.example.org"),
		):
			self.assertEqual(net.parse_host(text), host)

	def test_refused(self):
		for text in (
			"", None, 5, "localhost", "server", "127.0.0.1", "http://10.0.0.1/", "http://[::1]/", "http://2130706433/", "0x7f.1", "127.1", "example.org:8080", "http://example.org:443",
			"ftp://example.org", "file:///etc/passwd", "gopher://example.org", "http://user:pw@example.org", "exa mple.org", "example.org\r\nX: y", "-a.example", "a..example",
			"x" * 3000, "a" * 64 + ".example", "http://example.org:99999", "http://[example.org", "exam\x00ple.org", "javascript:alert(1)",
		):
			with self.subTest(text=text), self.assertRaises(net.SiteError):
				net.parse_host(text)

	def test_public_addresses(self):
		for address in ("8.8.8.8", "2606:4700::1111"):
			self.assertTrue(net.is_public(address))
		for address in (
			"127.0.0.1", "10.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1%eth0", "fc00::1", "ff02::1",
			"::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::", "::127.0.0.1", "fec0::1",
		):
			with self.subTest(address=address):
				self.assertFalse(net.is_public(address))


class Fetching(unittest.TestCase):
	def serve(self, reply):
		server = sites.Server(reply if callable(reply) else lambda request: reply)
		self.addCleanup(server.close)
		return server

	def test_private_addresses_are_never_dialled(self):
		server = self.serve(sites.answer())
		for addresses in (["127.0.0.1"], [sites.PUBLIC, "10.0.0.1"], ["::1"]):
			with sites.internet(http=server, names={"inside.example": addresses}) as dialled:
				with self.assertRaises(net.Refused):
					net.get("http://inside.example/", net.Budget(5))
				self.assertEqual(dialled, [])

	def test_redirects_are_checked_again(self):
		for target in ("http://inside.example/", "http://127.0.0.1/", "http://localhost/", "http://site.example:8080/", "ftp://site.example/", "file:///etc/passwd", "http://u:p@[::1]/", "//127.0.0.1/x"):
			server = self.serve(sites.answer(status="302 Found", headers=[f"Location: {target}"]))
			with self.subTest(target=target), sites.internet(http=server, names={"inside.example": ["10.0.0.1"]}) as dialled:
				answers, problem = net.follow("http://site.example/", net.Budget(5))
				self.assertEqual(len(answers), 1)
				self.assertTrue(problem)
				self.assertEqual(len(dialled), 1)

	def test_one_lookup_per_connection(self):
		answers = [[sites.PUBLIC], ["127.0.0.1"]]          # a name server that changes its mind
		server = self.serve(sites.answer())
		with sites.internet(http=server) as dialled:
			net.lookup = lambda host: answers.pop(0)
			net.get("http://site.example/", net.Budget(5))
			self.assertEqual(dialled, [(sites.PUBLIC, 80)])
			self.assertEqual(len(answers), 1)

	def test_endless_redirects(self):
		server = self.serve(sites.answer(status="302 Found", headers=["Location: /again"]))
		with sites.internet(http=server):
			answers, problem = net.follow("http://site.example/", net.Budget(5))
		self.assertEqual(len(answers), net.MAX_REDIRECTS + 1)
		self.assertIn("too often", problem)

	def test_slow_servers_end_in_time(self):
		whole = sites.answer("x" * 500)
		start, rest = whole.split(b"\r\n\r\n")

		def slow_body(request):
			yield start + b"\r\n\r\n"
			yield from sites.slowly(rest)

		for name, reply in (("headers", lambda request: sites.slowly(whole)), ("body", slow_body)):
			with self.subTest(name=name), sites.internet(http=self.serve(reply)):
				started = time.monotonic()
				with self.assertRaises(net.SiteError):
					net.get("http://site.example/", net.Budget(1))
				self.assertLess(time.monotonic() - started, 2.5)

	def test_large_answers_are_cut(self):
		bomb = gzip.compress(b"a" * (50 * 1024 * 1024))
		for body, headers in ((b"a" * (net.MAX_BODY * 2), []), (bomb, ["Content-Encoding: gzip"])):
			with sites.internet(http=self.serve(sites.answer(body, headers=headers))):
				self.assertLessEqual(len(net.get("http://site.example/", net.Budget(10)).body), net.MAX_BODY)

	def test_broken_answers(self):
		for reply in (b"", b"nonsense\r\n\r\n", b"HTTP/1.1 abc\r\n\r\n", b"HTTP/1.1 200 OK\r\n" + b"X: " + b"a" * 100000, b"HTTP/1.1 200 OK\r\n" + b"A: b\r\n" * 500 + b"\r\n"):
			with self.subTest(reply=reply[:30]), sites.internet(http=self.serve(reply)), self.assertRaises(net.SiteError):
				net.get("http://site.example/", net.Budget(3))

	def test_dropped_requests_are_sent_once_more(self):
		for replies, good in (([b"", sites.answer()], True), ([b"", b"", sites.answer()], False)):
			server = self.serve(lambda request: replies.pop(0))
			with self.subTest(good=good), sites.internet(http=server):
				if good:
					self.assertEqual(net.get("http://site.example/", net.Budget(5)).status, 200)
				else:
					with self.assertRaises(net.SiteError):
						net.get("http://site.example/", net.Budget(5))
				self.assertEqual(len(server.requests), 2)

	def test_request(self):
		server = self.serve(sites.answer())
		with sites.internet(http=server):
			net.get("http://site.example/a b?c=ü\"<", net.Budget(5), agent="Tester/1")
		request = server.requests[0].decode("ascii")
		self.assertTrue(request.startswith("GET /a%20b?c=%C3%BC%22%3C HTTP/1.1\r\nHost: site.example\r\n"), request)
		self.assertIn("User-Agent: Tester/1\r\n", request)
