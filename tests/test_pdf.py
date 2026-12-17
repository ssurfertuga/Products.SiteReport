"""PDF files and emails: nothing of a checked site becomes markup or a link."""

import os
import time
import unittest

from Products.SiteReport import mails
from Products.SiteReport import pdf
from Products.SiteReport import report

HOSTILE = '<b>bold</b> <img src="file:///etc/passwd"/> &amp; https://evil.example/x \u0416\u4e2d \u2192 \x00'


def made(values=(HOSTILE,), rows=1):
	found = report.new("site.example")
	lines = [report.row(f"Line {n}", value, report.PROBLEM, "Visit https://help.example/", "stated", value) for n in range(rows) for value in values]
	found.update(state=report.DONE, created=time.time(), sections=[report.section("overview", "Overview", lines)], credit={"text": "IP data", "url": "https://credit.example/"})
	return found


class Emails(unittest.TestCase):
	def test_addresses_are_not_clickable(self):
		text = mails.report_text(made())
		self.assertIn("https[:]//evil[.]example/x", text)
		self.assertNotIn("https://evil", text)
		self.assertIn("https://credit.example/", text)


@unittest.skipUnless(pdf.available(), "reportlab is not installed")
class Files(unittest.TestCase):
	def test_hostile_text(self):
		data = pdf.make(made())
		self.assertTrue(data.startswith(b"%PDF-"))
		for part in (b"/URI", b"/Annots", b"/JavaScript", b"evil.example"):
			self.assertNotIn(part, data)

	def test_text(self):
		write = pdf._Writer("")
		self.assertEqual(write.text("a\u2192b \u0416 \u00e9 \u0151").getPlainText(), "a->b ? \u00e9 o")
		self.assertEqual(write.text(HOSTILE).getPlainText().split(" https")[0], '<b>bold</b> <img src="file[:]///etc/passwd"/> &amp;')

	def test_long_reports(self):
		data = pdf.make(made(("x" * 5000, "word " * 2000, "", "\n" * 50), 60))
		self.assertGreater(data.count(b"/Type /Page\n") + data.count(b"/Type /Page "), 5)

	def test_wide_text(self):
		found = made()
		for letter in "W@":
			found["sections"][0]["rows"] = [report.row("Cookie " + letter * 2000, letter * 5000, report.PROBLEM, letter * 5000, "stated", letter * 5000)]
			self.assertTrue(pdf.make(found).startswith(b"%PDF-"))

	def test_fonts(self):
		import reportlab

		folder = os.path.join(os.path.dirname(reportlab.__file__), "fonts")
		pdf.check_font(os.path.join(folder, "VeraIt.ttf"))
		self.assertTrue(pdf.make(made(), os.path.join(folder, "VeraIt.ttf")).startswith(b"%PDF-"))
		for wrong in ("VeraIt.ttf", os.path.join(folder, "none.ttf"), __file__, "/" + "x" * 600):
			with self.subTest(wrong), self.assertRaises(ValueError):
				pdf.check_font(wrong)
