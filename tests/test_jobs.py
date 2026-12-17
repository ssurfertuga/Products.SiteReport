"""The threads, the saved reports and the limits."""

import threading
import time
import unittest
from unittest import mock

from Products.SiteReport import jobs
from Products.SiteReport import report

SETTINGS = {"stored": 10, "workers": 2, "seconds": 5, "keep": 60, "most": 5, "queue": 3, "per_visitor": 3, "per_hour": 6, "again_after": 5, "agent": "Tester"}


def wait(check):
	end = time.monotonic() + 5
	while not check():
		if time.monotonic() > end:
			raise AssertionError("it took too long")
		time.sleep(0.01)


class Jobs(unittest.TestCase):
	def setUp(self):
		self.runner = jobs.Runner()
		self.gate, self.running, self.most_running = threading.Event(), 0, 0
		lock = threading.Lock()

		def run(host, settings, publish, link="", earlier=None):
			with lock:
				self.running += 1
				self.most_running = max(self.most_running, self.running)
			publish({"state": report.RUNNING})
			self.gate.wait(5)
			with lock:
				self.running -= 1
			publish({"state": report.FAILED if host.startswith("bad") else report.DONE, "sections": []})

		patch = mock.patch.object(report, "run", run)
		patch.start()
		self.addCleanup(patch.stop)
		self.addCleanup(lambda: wait(lambda: not self.runner._queue and not self.running and self.runner._workers == self.runner._idle))
		self.addCleanup(self.gate.set)

	def state(self, key):
		return (self.runner.get(key, SETTINGS) or {}).get("state")

	def test_saved_reports(self):
		self.gate.set()
		key = self.runner.start("a.example", SETTINGS)
		wait(lambda: self.state(key) == report.DONE)
		self.assertEqual(self.runner.start("a.example", SETTINGS), key)
		self.assertNotEqual(self.runner.start("a.example", SETTINGS, again=True), key)
		bad = self.runner.start("bad.example", SETTINGS)
		wait(lambda: self.state(bad) == report.FAILED)
		self.assertNotEqual(self.runner.start("bad.example", SETTINGS), bad)

	def test_visitors_check_again_after_a_while(self):
		self.gate.set()
		settings = {**SETTINGS, "most": 100}
		first = self.runner.start("a.example", settings, "192.0.2.1")
		wait(lambda: self.state(first) == report.DONE)
		self.assertEqual(self.runner.start("a.example", settings, "192.0.2.2", again=True), first)
		self.runner.moved([first])                                            # also when the report is in the object
		self.assertEqual(self.runner.start("a.example", settings, "192.0.2.2", again=True), first)
		with mock.patch.object(time, "time", return_value=time.time() + 301):
			second = self.runner.start("a.example", settings, "192.0.2.2", again=True)
			self.assertNotEqual(second, first)
			wait(lambda: self.state(second) == report.DONE)
			self.assertEqual(self.runner.start("a.example", settings, "192.0.2.3", again=True), second)
			self.assertEqual(self.runner.start("a.example", settings, "192.0.2.3"), second)

	def test_moving_an_older_report_keeps_the_newest(self):
		self.gate.set()
		keys = []
		for _number in range(2):
			keys.append(self.runner.start("a.example", SETTINGS, again=True))
			wait(lambda: self.state(keys[-1]) == report.DONE)
		self.runner.moved([keys[1]])
		self.runner.moved([keys[0]])
		self.assertEqual(self.runner.start("a.example", SETTINGS), keys[1])

	def test_threads_and_queue_are_limited(self):
		for number in range(2):
			self.runner.start(f"{number}.example", SETTINGS)
			wait(lambda: self.running == number + 1)
		keys = [self.runner.start(f"w{number}.example", SETTINGS) for number in range(3)]
		with self.assertRaises(jobs.Busy):
			self.runner.start("more.example", SETTINGS)
		self.assertEqual(self.runner.start("w0.example", SETTINGS, again=True), keys[0])
		self.gate.set()
		wait(lambda: all(self.state(k) == report.DONE for k in keys))
		self.assertEqual(self.most_running, 2)

	def test_visitor_limits(self):
		self.gate.set()
		settings = {**SETTINGS, "queue": 100}
		for number in range(3):
			self.runner.start(f"{number}.example", settings, "2001:db8::1")
		with self.assertRaises(jobs.Busy):
			self.runner.start("x.example", settings, "2001:db8::ffff")
		self.runner.start("2.example", settings, "2001:db8::1")              # a saved report costs nothing
		for number in range(3):
			self.runner.start(f"v{number}.example", settings, f"192.0.2.{number}")
		with self.assertRaises(jobs.Busy):
			self.runner.start("y.example", settings, "192.0.2.9")
		self.runner.start("y.example", settings)                              # the ZMI has no visitor limits

	def test_old_reports_are_forgotten(self):
		self.gate.set()
		keys = []
		for number in range(8):
			keys.append(self.runner.start(f"{number}.example", SETTINGS))
			wait(lambda: self.state(keys[-1]) == report.DONE)
		self.assertLessEqual(len(self.runner.all(SETTINGS)), SETTINGS["most"])
		self.assertIsNone(self.runner.get(keys[0], SETTINGS))
		with mock.patch.object(time, "time", return_value=time.time() + 3601):
			self.assertIsNone(self.runner.get(keys[-1], SETTINGS))

	def test_strange_keys(self):
		for key in (None, ["a"], "", "x" * 10000):
			self.assertIsNone(self.runner.get(key, SETTINGS))
