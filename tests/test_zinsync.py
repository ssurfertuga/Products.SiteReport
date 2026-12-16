"""Copied with Products.ZInSync between two folders. Skipped where ZInSync is not installed."""

import tempfile
import unittest

from Testing import ZopeTestCase

try:
	from Products.ZInSync import compare
	from Products.ZInSync import handlers
	from Products.ZInSync import package
	from Products.ZInSync import transfer
except ImportError:
	raise unittest.SkipTest("Products.ZInSync is not installed") from None
from Products.SiteReport.store import ReportStore

ZopeTestCase.installProduct("ZInSync", quiet=1)
ZopeTestCase.installProduct("SiteReport", quiet=1)
LIMIT = 100 << 20


class Copying(ZopeTestCase.ZopeTestCase):
	name = "report"

	def afterSetUp(self):
		self.setRoles(["Manager"])
		for side in ("one", "two"):
			self.folder.manage_addFolder(side)
		self.one, self.two = self.folder.one, self.folder.two
		self.one.manage_addProduct["SiteReport"].manage_addSiteReport(self.name, "First")

	def copy(self):
		"""Copy everything of the first folder like a server does it: (paths that arrived, what was left out)."""
		entries = [[e for e in compare.listing(side, "", True)["entries"] if e["path"]] for side in (self.one, self.two)]
		actions, skipped = transfer.build(*entries, transfer.MERGE, {}, set(self.one.objectIds()))
		actions, refused = transfer.check(self.two, actions, transfer.Rules())
		stream, self.backup = tempfile.TemporaryFile(), tempfile.TemporaryFile()
		wanted = [(a["path"], a["source"], a["action"]) for a in actions]
		try:
			transfer.pack(self.one, wanted, stream, LIMIT)
		except ValueError:
			stream = tempfile.TemporaryFile()
			transfer.pack(self.one, [w[:2] for w in wanted], stream, LIMIT)          # before 1.0.0
		self.sent = b"".join(data.read() + repr(record).encode() for record, data in package.read(stream))
		self.index = transfer.apply(self.two, actions, stream, self.backup, LIMIT)
		self.actions = actions
		return [a["action"] for a in actions], skipped + refused

	def undo(self):
		actions, skipped = transfer.check(self.two, transfer.build_restore(self.two, self.actions, self.index), transfer.Rules())
		self.assertEqual(skipped, [])
		transfer.apply(self.two, actions, self.backup, tempfile.TemporaryFile(), LIMIT, restoring=True)

	def status(self):
		found = [{e["path"]: e for e in compare.listing(side, "", True)["entries"]} for side in (self.one, self.two)]
		return compare.status_of(found[0][self.name], found[1][self.name])[0]

	def test_the_handler_is_found(self):
		self.assertIn("Products.SiteReport.sitereport.SiteReport", handlers.registry())

	def test_settings_travel_and_reports_stay(self):
		here = self.one.report
		here.workers, here.refused, here.mail_from = 4, ("example.org",), "reports@example.org"
		here.saved_reports(create=True)
		self.assertEqual(self.copy(), (["add"], []))
		there = self.two.report
		self.assertEqual((there.title, there.workers, there.refused, there.mail_from), ("First", 4, ("example.org",), "reports@example.org"))
		self.assertIsNone(there._saved)
		self.assertNotEqual((there._identity, there._form_key), (here._identity, here._form_key))
		for value in (here._identity.encode(), repr(here._form_key).encode()):
			self.assertNotIn(value, self.sent)
		self.assertEqual(self.status(), compare.SAME)

	def test_an_update_leaves_reports_and_keys(self):
		self.copy()
		there = self.two.report
		there._saved = ReportStore()
		before = there._saved, there._identity, there._form_key
		self.assertEqual(self.status(), compare.SAME)
		self.one.report.seconds = 60
		self.assertEqual(self.status(), compare.DIFFERENT)
		self.assertEqual(self.copy()[0], ["update"])
		self.assertEqual((there.seconds, there._saved, there._identity, there._form_key), (60, *before))
		self.undo()
		self.assertEqual((self.two.report.seconds, self.two.report._saved, self.two.report._identity), (25, *before[:2]))


if __name__ == "__main__":
	unittest.main()
