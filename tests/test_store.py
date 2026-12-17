"""Reports that move from memory into the object, with a real database and the background thread."""

import contextlib
import threading
import time
import unittest
from unittest import mock

import transaction
import ZODB
from ZODB.POSException import ConflictError

from Products.SiteReport import jobs
from Products.SiteReport import report
from Products.SiteReport import store
from Products.SiteReport.sitereport import SiteReport
from test_jobs import wait


def finished(host, created=0.0):
	return {**report.new(host), "state": report.DONE, "created": created}


class Store(unittest.TestCase):
	def test_only_the_newest_stay_but_kept_ones_always(self):
		saved = store.ReportStore()
		saved.add([("old", finished("old.example", 1.0))], 2, kept=True)
		saved.add([(f"k{n}", finished(f"{n}.example", n + 2.0)) for n in range(5)], 2)
		self.assertEqual(sorted(key for key, _summary in saved.summaries()), ["k3", "k4", "old"])
		self.assertEqual((saved.get("old")["host"], saved.get("k0"), saved.get(None)), ("old.example", None, None))
		saved.keep(["k3", "k0"])
		saved.add([], 0)
		self.assertEqual(sorted(saved._reports), ["k3", "old"])


class Older(unittest.TestCase):
	def test_store_made_before_1_1_0(self):
		saved = store.ReportStore()
		for number in range(3):
			saved.add([(f"k{number}", {**report.new("a.example"), "state": report.DONE, "created": 100.0 + number})], 100)
		saved.add([("bad", {**report.new("a.example"), "state": report.FAILED, "created": 200.0})], 100)
		saved._hosts = None                                                   # older ones have no such list
		self.assertEqual(saved.newest("a.example")["created"], 102.0)
		self.assertIsNone(saved.newest("b.example"))
		saved.add([("b", {**report.new("b.example"), "state": report.DONE, "created": 50.0})], 100)
		self.assertEqual((saved.newest("a.example")["created"], saved.newest("b.example")["created"]), (102.0, 50.0))


class Moving(unittest.TestCase):
	def setUp(self):
		self.db = ZODB.DB(None)
		self.addCleanup(self.db.close)
		with self.db.transaction() as connection:
			connection.root.sitereport = SiteReport("sitereport")

		def run(host, settings, publish, link="", earlier=None):
			publish({"state": report.DONE})

		for patch in (mock.patch.object(report, "run", run), mock.patch.object(jobs, "TIDY_SECONDS", 0.05), mock.patch.object(jobs, "RETRY_SECONDS", 0.05)):
			patch.start()
			self.addCleanup(patch.stop)

	@contextlib.contextmanager
	def object(self):
		manager = transaction.TransactionManager()
		connection = self.db.open(manager)
		try:
			yield connection.root.sitereport
		finally:
			manager.abort()
			connection.close()

	def stored(self):
		with self.object() as found:
			saved = found.saved_reports()
			return {} if saved is None else {key: s["name"] for key, s in saved.summaries()}

	def age(self, runner, key, minutes):
		runner._publish(key, {"created": time.time() - minutes * 60})

	def test_after_an_hour(self):
		with self.object() as found:
			runner = found._runner()
			old, new = found._start("old.example"), found._start("new.example")
		wait(lambda: all(r["state"] == report.DONE for r in runner._reports.values()))
		time.sleep(0.2)
		self.assertEqual(self.stored(), {})
		self.age(runner, old, 61)
		wait(lambda: old not in runner._reports)
		self.assertEqual((self.stored(), list(runner._reports)), ({old: "old.example"}, [new]))
		with self.object() as found:
			self.assertEqual(found.report(old)["state"], report.DONE)
		self.age(runner, new, 61)
		wait(lambda: not runner._tidying)
		self.assertEqual(sorted(self.stored().values()), ["new.example", "old.example"])
		with self.object() as found:
			self.assertNotIn(found._start("old.example"), (old, new))          # the hour is over: checked again

	def test_many_reports_move_early(self):
		with self.object() as found:
			found.most = 10
			runner = found._runner()
			keys = [found._start(f"{n}.example") for n in range(13)]
			wait(lambda: len(runner._reports) == 10)
		self.assertEqual(sorted(self.stored()), sorted(keys[:3]))

	def test_conflicts_and_errors(self):
		real, calls = store.ReportStore.add, []

		def add(*args, **options):
			calls.append(1)
			if len(calls) in (1, 2):
				raise ConflictError
			if len(calls) == 3:
				raise OSError("disk full")
			return real(*args, **options)

		with mock.patch.object(store.ReportStore, "add", add), self.assertLogs("SiteReport", "ERROR"), self.object() as found:
			runner, key = found._runner(), found._start("old.example")
			wait(lambda: runner._reports.get(key, {}).get("state") == report.DONE)
			self.age(runner, key, 61)
			wait(lambda: not runner._tidying)
		self.assertEqual((len(calls), self.stored()), (4, {key: "old.example"}))

	def test_deleted_object(self):
		self.assertTrue(store.save(self.db, b"\0" * 7 + b"\x77", [("k", finished("x.example"))], 10))

	def test_no_connection_stays_open(self):
		with self.object() as found:
			oid = found._p_oid
		threads = [threading.Thread(target=store.save, args=(self.db, oid, [(f"k{n}", finished(f"{n}.example", float(n)))], 100)) for n in range(6)]
		for thread in threads:
			thread.start()
		for thread in threads:
			thread.join()
		self.assertEqual(len(self.stored()), 6)
		self.assertEqual(sum(1 for c in self.db.connectionDebugInfo() if c["opened"]), 0)
