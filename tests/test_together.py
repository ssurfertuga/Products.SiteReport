"""Steps at the same time: the limit, errors, and that nothing is left running."""

import threading
import time
import unittest

import sites
from Products.SiteReport import report
from Products.SiteReport import together


class Steps(unittest.TestCase):
	def test_limit(self):
		lock, now, most = threading.Lock(), 0, 0

		def work():
			nonlocal now, most
			with lock:
				now += 1
				most = max(most, now)
			time.sleep(0.05)
			with lock:
				now -= 1

		with together.Together(3) as steps:
			for _number in range(9):
				steps.start(work)
		self.assertEqual((now, most), (0, 3))

	def test_results_and_errors(self):
		with together.Together() as steps:
			self.assertEqual(steps.start(pow, 2, 5).result(), 32)
			failed = steps.start(int, "x")
			with self.assertRaises(ValueError):
				failed.result()

	def test_the_end_waits_also_after_an_error(self):
		done = []

		def inner():
			time.sleep(0.1)
			done.append("inner")

		with self.assertRaises(KeyError), together.Together(2) as steps:
			steps.start(lambda: (time.sleep(0.05), steps.start(inner)))
			raise KeyError
		self.assertEqual(done, ["inner"])


class SlowSite(unittest.TestCase):
	def test_report_is_faster_and_polite(self):
		authority = sites.Authority()
		lock, now, most = threading.Lock(), 0, 0

		def reply(request):
			nonlocal now, most
			with lock:
				now += 1
				most = max(most, now)
			time.sleep(0.5)
			with lock:
				now -= 1
			return sites.answer()

		plain, secure = sites.Server(reply), sites.Server(reply, authority.server_context("site.example"))
		self.addCleanup(plain.close)
		self.addCleanup(secure.close)
		result = report.new("site.example")
		with sites.internet(plain, secure, authority) as dialled:
			report.run("site.example", {"seconds": 20, "agent": "Tester"}, result.update)
		self.assertEqual(result["state"], report.DONE)
		self.assertEqual([s["id"] for s in result["sections"]], ["warnings", "overview", "network", "servers", "encryption", "certificate", "chain", "mail", "security", "sharing", "technology"])
		self.assertEqual(most, 2)                         # http and https waited together
		self.assertLess(result["seconds"], 1.9)           # one after the other: 3 seconds
		self.assertLessEqual(len(dialled), 12)
		self.assertFalse([t for t in threading.enumerate() if t.name == "SiteReport step"])
