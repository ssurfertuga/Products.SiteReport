"""Reports on a bare address, and what the settings refuse."""

import json
import unittest

import sites
from Products.SiteReport import net
from Products.SiteReport import report
from test_locations import CITY
from test_locations import Files as Base

SIX = "2606:4700:20::1"


class Addresses(Base):
	def address(self, host=sites.PUBLIC, https=None, http=sites.answer(headers=["Server: nginx"]), refused=(), dns=None, records=None, **options):
		secure = sites.Server(lambda request: https, self.authority.server_context(**options)) if https else None
		plain = sites.Server(lambda request: http) if http else None
		for server in (secure, plain):
			if server:
				self.addCleanup(server.close)
		result = report.new(host)
		with sites.internet(plain, secure, self.authority, dns, records) as self.dialled:
			report.run(host, {"seconds": 20, "agent": "Tester", "locations": str(self.folder), "refused": refused}, result.update)
		self.requests = (secure or plain).requests if secure or plain else []
		return result

	def test_web_server(self):
		self.write("a.mmdb", "DBIP-City-Lite", {sites.PUBLIC: CITY})
		result = self.address(https=sites.answer(headers=["Server: nginx"]), records={"14.215.184.93.in-addr.arpa PTR": ["host.example."]})
		self.assertEqual((result["state"], result["error"]), ("done", ""))
		self.assertEqual([s["id"] for s in result["sections"]], ["overview", "network", "servers", "encryption", "certificate", "chain"])
		network = self.rows(result, "network")
		self.assertEqual([network[n]["value"] for n in ("Address", "Points back to", "Location")], [sites.PUBLIC, f"{sites.PUBLIC}: host.example", "Sample Town, North, Utopia"])
		self.assertFalse({"Domain", "DNSSEC", "Name servers", "Registration"} & set(network))
		encryption = self.rows(result, "encryption")
		self.assertEqual((encryption["Trusted"]["rating"], encryption["Unencrypted address"]["rating"]), ("info", "info"))
		self.assertIn("for a name, not for this address", encryption["Trusted"]["value"])
		self.assertNotIn("Only encrypted (HSTS)", encryption)
		self.assertFalse([r["name"] for s in result["sections"] for r in s["rows"] if r["rating"] == "problem"])
		self.assertIn(f"Host: {sites.PUBLIC}\r\n".encode(), self.requests[0])
		self.assertFalse({r["name"] for r in result["records"]} & {"site.example", sites.PUBLIC})

	def test_bad_certificate_is_still_a_problem(self):
		encryption = self.rows(self.address(https=sites.answer(), own=True), "encryption")
		self.assertEqual(encryption["Trusted"]["rating"], "problem")

	def test_only_http(self):
		result = self.address()
		self.assertEqual(self.rows(result, "encryption")["Encryption"]["rating"], "info")
		self.assertEqual(self.rows(result, "overview")["Final address"]["rating"], "info")

	def test_no_web_server(self):
		result = self.address(http=None)
		self.assertEqual(result["state"], "done")
		self.assertEqual(self.rows(result, "overview")["Web server"]["value"], "does not answer on ports 80 and 443")
		self.assertIn("Points back to", self.rows(result, "network"))

	def test_ipv6(self):
		result = self.address(SIX)
		self.assertEqual(self.rows(result, "overview")["Final address"]["value"], f"http://[{SIX}]/")
		self.assertIn(f"Host: [{SIX}]\r\n".encode(), self.requests[0])
		self.assertEqual({a for a, _port in self.dialled}, {SIX})

	def test_refused(self):
		for host, refused, dns in (
			(sites.PUBLIC, (sites.PUBLIC,), None), (sites.PUBLIC, ("93.184.0.0/16",), None), (SIX, ("2606:4700::/32",), None),
			("site.example", ("93.184.0.0/16",), None), ("site.example", ("example",), None),
			("93.184.215.99", ("secret.example",), {"secret.example": ["93.184.215.99"]}),          # the address of a refused site
		):
			with self.subTest(host=host, refused=refused):
				result = self.address(host, refused=refused, dns=dns)
				self.assertEqual((result["state"], result["error"], self.dialled, result["records"]), ("failed", "this site is not checked here", [], []))

	def test_redirect_to_a_refused_site(self):
		result = self.address("site.example", http=sites.answer(status="302 Found", headers=["Location: http://secret.example/"]), refused=("secret.example",))
		self.assertIn("this site is not checked here", self.rows(result, "overview")["Problem"]["value"])

	def test_refused_site_that_has_no_address(self):
		self.assertEqual(self.address(refused=("inside.example",), dns={"inside.example": ["10.0.0.1"]})["state"], "done")


class Typed(unittest.TestCase):
	def test_addresses(self):
		for text, host in (
			("1.1.1.1", "1.1.1.1"), (" 1.1.1.1. ", "1.1.1.1"), ("https://1.1.1.1/x", "1.1.1.1"), ("1.1.1.1:443", "1.1.1.1"), ("2606:4700:20:0::1", SIX), (f"[{SIX}]", SIX),
			(f"http://[{SIX}]/", SIX), ("::ffff:1.1.1.1", "1.1.1.1"),
		):
			self.assertEqual(net.parse_host(text), host, text)

	def test_not_public(self):
		for text in ("10.0.0.1", "127.0.0.1", "::1", "[::1]", "fe80::1%eth0", "::ffff:10.0.0.1", "64:ff9b::a00:1", "169.254.169.254", "0.0.0.0", "http://192.168.0.1/", "224.0.0.1", "fc00::1"):
			with self.subTest(text=text), self.assertRaises(net.SiteError):
				net.parse_host(text)


del Base
