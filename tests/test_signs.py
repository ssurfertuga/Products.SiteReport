"""Warning signs: known names in other domains, the public lists, and when a report says phishing."""

import datetime
import os
import pathlib
import tempfile
import time
import unittest
from unittest import mock

from Products.SiteReport import known
from Products.SiteReport import links
from Products.SiteReport import lists
from Products.SiteReport import net
from Products.SiteReport import signs
from Products.SiteReport.page import Page

NAMES = known.parse(known.DEFAULT)
TODAY = datetime.datetime.now(datetime.UTC)


def find(host):
	labels = host.split(".")
	found = known.find(host, ".".join(labels[-3:] if host.endswith(".co.uk") else labels[-2:]), NAMES)
	return found and (found.known.name, found.how, found.below)


class KnownNames(unittest.TestCase):
	def test_names_in_other_domains(self):
		for host, name, how, below in (
			("mastercardcr.com", "mastercard", known.CONTAINS, False), ("coinbase-login.com", "coinbase", known.CONTAINS, False), ("pay-pal.net", "paypal", known.CONTAINS, False),
			("ledger-wallet-update.com", "ledger", known.CONTAINS, False), ("ledgerlogin.com", "ledger", known.CONTAINS, False), ("dhl-paket.info", "dhl", known.CONTAINS, False),
			("paypal.com.evil.example", "paypal", known.CONTAINS, True), ("trezor-suite.app", "trezor", known.CONTAINS, False),
			("c0inbase.com", "coinbase", known.LOOKS, False), ("paypai.com", "paypal", known.LOOKS, False), ("arnazon.com", "amazon", known.LOOKS, False), ("xn--pypal-4ve.com", "paypal", known.LOOKS, False),
		):
			with self.subTest(host):
				self.assertEqual(find(host), (name, how, below))

	def test_longer_words_first(self):
		self.assertEqual(known.BY_LENGTH, sorted(known.BY_LENGTH, key=len, reverse=True))
		for host, name in (("paymentledger.com", "ledger"), ("accountskraken.com", "kraken"), ("walletsledger.com", "ledger")):          # not only "pay", "account", "wallet"
			self.assertEqual(find(host), (name, known.CONTAINS, False))

	def test_owners_and_ordinary_words(self):
		for host in (
			"www.coinbase.com", "mastercard.com", "amazon.co.uk", "my-bitcoin-blog.com", "cryptonews-example.com", "bitcoin.example", "visaginas-hotel.com", "amazonas-tours.com", "visa-consulting.com",
			"start-ups-berlin.com", "apple-pie.com", "kraken-rum.com", "my-finance.com", "revolt.com", "revolution.example", "opensearch.example", "huaweicloud.com", "example.co.uk", "site.example",
		):
			with self.subTest(host):
				self.assertIsNone(find(host))

	def test_list_of_the_administrator(self):
		found = known.parse("\n *Acme : acme.example , acme.test\nsecondbank: bank.example\n")
		self.assertEqual([(k.name, k.word, k.domains) for k in found], [("acme", True, ("acme.example", "acme.test")), ("secondbank", False, ("bank.example",))])
		for wrong in ("acme", "acme:", "a b: acme.example", "ab: acme.example", "acme: localhost", "<b>: x.example"):
			with self.subTest(wrong), self.assertRaises(ValueError):
				known.parse(wrong)

	def test_imitated_letters(self):
		self.assertTrue(known.imitates("xn--pypal-4ve.com"))
		for host in ("paypal.com", "xn--mnchen-3ya.example", "xn--e1afmkfd.xn--p1ai"):
			self.assertFalse(known.imitates(host), host)


class Judgement(unittest.TestCase):
	def judge(self, host="mastercardcr.example", age=24, exempt=(), **facts):
		made = signs.Facts()
		made.registered = None if age is None else TODAY - datetime.timedelta(days=age, hours=1)
		made.secure = made.trusted = made.takes_mail = True
		for name, value in facts.items():
			setattr(made, name, value)
		section = signs.warnings(host, ".".join(host.split(".")[-2:]), NAMES, exempt, made)
		self.assertIn(signs.REMINDER if section["rows"][0]["value"] != "not looked for" else "", section["rows"][-1]["advice"])
		return {r["name"]: r for r in section["rows"]}

	def test_known_name_and_young_domain(self):
		rows = self.judge()
		self.assertEqual(next(iter(rows)), signs.PHISHING)
		self.assertEqual((rows[signs.PHISHING]["value"], rows[signs.PHISHING]["rating"]), ("This is probably a phishing site", "problem"))
		self.assertEqual(rows["Age of the domain"]["value"], "registered 24 days ago")
		self.assertNotIn("Mail", rows)
		rows = self.judge(takes_mail=False, refuses=True)
		self.assertIn("Mail", rows)
		self.assertIn("Answer", rows)

	def test_one_sign_is_not_enough(self):
		self.assertNotIn(signs.PHISHING, self.judge(age=100))
		self.assertIn("Known name", self.judge(age=100))
		self.assertNotIn(signs.PHISHING, self.judge(age=None))
		self.assertNotIn(signs.PHISHING, self.judge("bitcoin-news.example"))
		self.assertEqual(list(self.judge(age=1000)), [signs.TITLE])
		self.assertIn("Known name", self.judge("paypal.com.evil.example", age=1000))
		self.assertEqual(self.judge("site.example", age=1000)[signs.TITLE]["value"], "none found")

	def test_limit_of_the_age(self):
		self.assertIn(signs.PHISHING, self.judge(age=89))
		self.assertNotIn(signs.PHISHING, self.judge(age=90))

	def test_lists(self):
		rows = self.judge("site.example", 5000, reports=[lists.Report("list A", False, "copy 1"), lists.Report("list B", True, "copy 2")])
		self.assertEqual(list(rows)[:2], [signs.PHISHING, "Public lists"])
		self.assertEqual((rows["Public lists"]["value"], rows["Public lists"]["source"]), ("named on list B", "copy 2"))
		rows = self.judge("site.example", 5000, reports=[lists.Report("list A", False, "copy 1")])
		self.assertEqual([r["value"] for r in rows.values()], ["none found", "not named"])
		self.assertEqual(self.judge("site.example", 5000, reports=[lists.Report("list A")])["Public lists"]["value"], "could not be checked")

	def test_exempted(self):
		rows = self.judge("www.mastercardcr.example", exempt=("mastercardcr.example",), reports=[lists.Report("x", True, "c")])
		self.assertEqual([r["value"] for r in rows.values()], ["not looked for"])

	def test_forms(self):
		page = Page()
		page.secrets = ["https://collect.example/x", "/login", "https://login.site.example/", ""]
		self.assertIn("collect.example", self.judge("site.example", 5000, pages=[("https://www.site.example/", page)])["Forms"]["value"])
		page.secrets.pop(0)
		self.assertNotIn("Forms", self.judge("site.example", 5000, pages=[("https://www.site.example/", page)]))


	def test_the_same_domain_is_no_sign(self):
		page = Page()
		page.secrets = ["https://login.site.example/x"]
		way = links.Way()
		way.hosts = ["m.site.example", "www.site.example"]
		rows = self.judge("www.site.example", 5000, pages=[("https://shop.site.example/", page)], way=way)
		self.assertEqual(list(rows), [signs.TITLE])


class Lists(unittest.TestCase):
	def setUp(self):
		self.folder = tempfile.mkdtemp(prefix="sitereport-")
		lists._tried.clear()
		self.replies, self.asked = [], []
		self.settings = {"own_lists": ("https://lists.example/bad.txt",), "lists_folder": self.folder}

		def get(url, budget, agent, context=None, most=0, headers=()):
			self.asked.append((url, dict(headers)))
			status, body, *tag = self.replies.pop(0)
			found = mock.Mock(status=status, body=body, size=len(body))
			found.header = lambda name: tag[0] if tag and name == "ETag" else ""
			return found

		patch = mock.patch.object(net, "get", get)
		patch.start()
		self.addCleanup(patch.stop)
		self.name, self.source = next(iter(lists.chosen(self.settings).items()))

	def look(self, host, never=()):
		labels = host.split(".")
		return lists.look_up(host, ".".join(labels[-2:]), self.settings, net.Budget(20), never)[0]

	def test_formats(self):
		self.assertEqual(lists.names_in(b"# note\nBad.example\n0.0.0.0 two.example # x\n<script>\nhttp://three.example/\nfour.example/page\ngithub.io\n"), {"bad.example", "two.example"})
		self.assertEqual(lists.names_in(b'{"blacklist": ["a.example", "b.example/page", 3], "whitelist": ["c.example"]}'), {"a.example"})
		for wrong in (b"{", b"[" * 100000):
			with self.assertRaises(ValueError):
				lists.names_in(wrong)
		self.assertEqual(lists.names_in(b'{"blacklist": 5}'), set())

	def test_strange_lists_take_no_time(self):
		started = time.monotonic()
		self.assertEqual(lists.names_in(("\u00e9" * 3000000 + "\nbad.example\n" + "\u00e9." * 500000).encode()), {"bad.example"})
		self.assertLess(time.monotonic() - started, 3)

	def test_look_up(self):
		self.replies = [(200, b"bad.example\nx.shop.example\n", '"one"')]
		self.assertTrue(self.look("www.bad.example").listed)
		self.assertIn("copy of 20", self.look("bad.example").copy)
		for host in ("good.example", "notbad.example", "shop.example", "example"):
			self.assertFalse(self.look(host).listed, host)
		self.assertTrue(self.look("x.shop.example").listed)
		self.assertFalse(self.look("www.bad.example", {"bad.example"}).listed)
		self.assertEqual(self.asked, [("https://lists.example/bad.txt", {})])

	def test_renewing(self):
		names = "\n".join(f"n{i}.example" for i in range(10)).encode()
		self.replies = [(200, names, '"one"')]
		lists.download(self.folder, self.name, self.source)
		self.replies = [(304, b"")]
		with mock.patch.object(time, "time", return_value=time.time() + 7200):
			lists.download(self.folder, self.name, self.source)
			self.assertAlmostEqual(lists.about(self.folder, self.name)["read"], time.time())
		self.assertEqual(self.asked[-1][1], {"If-None-Match": '"one"'})
		for reply in ((200, b"n1.example\n"), (500, b""), (200, b"<html>")):
			self.replies = [reply]
			with self.subTest(reply), self.assertRaises((ValueError, OSError)):
				lists.download(self.folder, self.name, self.source)
		self.assertEqual(lists.about(self.folder, self.name)["count"], 10)
		self.assertEqual(os.listdir(self.folder), [f"sitereport-{self.name}.txt"])

	def test_failures(self):
		self.replies = [(500, b"")]
		with self.assertLogs("SiteReport", "WARNING"):
			self.assertEqual((self.look("bad.example").listed, self.look("bad.example").copy), (False, ""))
		self.assertEqual(len(self.asked), 1)                                   # not tried again at once
		self.assertEqual(lists.look_up("bad.example", "bad.example", {}, net.Budget(5)), [])
		pathlib.Path(self.folder, f"sitereport-{self.name}.txt").write_text("nonsense")
		self.assertIsNone(lists.about(self.folder, self.name))
		self.assertEqual(self.look("bad.example").copy, "")

	def test_old_copy(self):
		self.replies = [(200, b"bad.example\n"), (500, b"")]
		lists.download(self.folder, self.name, self.source)
		with mock.patch.object(time, "time", return_value=time.time() + 4 * 86400), self.assertLogs("SiteReport", "WARNING"):
			found = self.look("bad.example")
		self.assertTrue(found.listed)
		self.assertIn("which is old", found.copy)
