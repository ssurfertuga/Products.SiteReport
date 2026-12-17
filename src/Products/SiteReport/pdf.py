"""A report as a PDF file. Needs the package reportlab; without it there is just no PDF.

All text goes through escape(), because reportlab reads markup, and addresses of the checked site are written so that PDF viewers don't make them clickable.
"""

import io
import os
import threading
import time
import unicodedata
from xml.sax.saxutils import escape

from Products.SiteReport import net
from Products.SiteReport import rows

try:
	import reportlab
	from reportlab.lib import colors
	from reportlab.lib.pagesizes import A4
	from reportlab.lib.styles import ParagraphStyle
	from reportlab.lib.units import mm
	from reportlab.pdfbase import pdfmetrics
	from reportlab.pdfbase.ttfonts import TTFError
	from reportlab.pdfbase.ttfonts import TTFont
	from reportlab.platypus import Paragraph
	from reportlab.platypus import SimpleDocTemplate
	from reportlab.platypus import Spacer
	from reportlab.platypus import Table
	from reportlab.platypus import TableStyle
except ImportError:
	reportlab = None

COLOURS = {rows.GOOD: "#1f7a43", rows.IMPROVE: "#8a5a00", rows.PROBLEM: "#a8322a", rows.INFO: "#4a4f55"}
REPLACED = {"→": "->", "←": "<-", "\u00a0": " "}
MOST = 1500                  # characters of one field
_lock = threading.Lock()          # reportlab's fonts are shared; one file at a time also keeps Zope's other threads working


def available():
	return reportlab is not None


def check_font(path):
	"""ValueError when the file can't be used."""
	if not os.path.isabs(path) or len(path) > 500:
		raise ValueError("font for PDF: enter the whole path of the file, beginning with /")
	if not available():
		raise ValueError("font for PDF: the package reportlab is not installed")
	try:
		TTFont("SiteReportTest", path)
	except (OSError, TTFError, ValueError, KeyError, IndexError):
		raise ValueError("font for PDF: this is not a TrueType font (.ttf) that Zope can read") from None


def _fonts(path):
	"""(normal, bold) names of registered fonts, and the characters they both have."""
	folder = os.path.join(os.path.dirname(reportlab.__file__), "fonts")
	files = (path, path) if path else (os.path.join(folder, "Vera.ttf"), os.path.join(folder, "VeraBd.ttf"))
	names = []
	for file in files:
		name = f"SiteReport {file}"
		if name not in pdfmetrics.getRegisteredFontNames():
			pdfmetrics.registerFont(TTFont(name, file))
		names.append(name)
	one, two = (set(pdfmetrics.getFont(name).face.charToGlyph) for name in names)
	return (*names, one & two)


class _Writer:
	def __init__(self, font):
		self.normal, self.bold, self._known = _fonts(font)
		base = {"fontName": self.normal, "fontSize": 8.5, "leading": 11, "splitLongWords": 1, "textColor": colors.HexColor("#1c1f22")}
		self.styles = {
			"text": ParagraphStyle("text", **base),
			"name": ParagraphStyle("name", **{**base, "fontName": self.bold}),
			"small": ParagraphStyle("small", **{**base, "fontSize": 7.5, "leading": 9.5, "textColor": colors.HexColor("#4a4f55")}),
			"title": ParagraphStyle("title", **{**base, "fontName": self.bold, "fontSize": 16, "leading": 20, "spaceAfter": 2 * mm}),
			"part": ParagraphStyle("part", **{**base, "fontName": self.bold, "fontSize": 11, "leading": 14, "spaceBefore": 5 * mm, "spaceAfter": 1.5 * mm, "keepWithNext": 1}),
			**{rating: ParagraphStyle(rating, **{**base, "fontName": self.bold, "textColor": colors.HexColor(colour)}) for rating, colour in COLOURS.items()},
		}

	def _letter(self, ch):
		if ord(ch) in self._known:
			return ch
		if ch in REPLACED:
			return REPLACED[ch]
		plain = "".join(c for c in unicodedata.normalize("NFKD", ch) if ord(c) in self._known and not unicodedata.combining(c))
		return plain or "?"

	def text(self, text, style="text", defuse=True):
		text = net.clean(text, MOST)
		return Paragraph(escape("".join(map(self._letter, net.defuse(text) if defuse else text))), self.styles[style])


def make(found, font=""):
	"""The PDF file of a finished report, as bytes."""
	with _lock:
		return _make(found, font)


def _make(found, font):
	write, stream = _Writer(font), io.BytesIO()
	checked = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(found.get("created") or found["started"]))
	every = [r for s in found["sections"] for r in s["rows"]]
	counts = ", ".join(f"{rating}: {sum(r['rating'] == rating for r in every)}" for rating in (rows.PROBLEM, rows.IMPROVE, rows.GOOD))
	story = [write.text(f"Site report: {found['name']}", "title"), write.text(f"Checked on {checked}. {counts}.")]
	for section in found["sections"]:
		story.append(write.text(section["title"], "part"))
		table = []
		for r in section["rows"]:
			value = [write.text(f"{r['value']} ({r['certainty']})" if r["certainty"] else r["value"])]
			value += [write.text(r["source"], "small")] if r["source"] else []
			value += [write.text(r["advice"], "small", defuse=False)] if r["advice"] else []
			table.append([write.text(r["name"], "name", defuse=r["name"].startswith("Cookie ")), write.text(r["rating"], r["rating"]), value])
		if table:
			story.append(Table(table, colWidths=[44 * mm, 18 * mm, 107 * mm], hAlign="LEFT", splitInRow=1, style=TableStyle([
				("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEABOVE", (0, 0), (-1, -1), 0.3, colors.HexColor("#c4c8cc")),
				("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 4), ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
			])))
	if found.get("credit"):
		story += [Spacer(1, 4 * mm), write.text(f"{found['credit']['text']}: {found['credit']['url']}", "small", defuse=False)]

	def foot(canvas, document):
		canvas.setFont(write.normal, 7.5)
		canvas.setFillColor(colors.HexColor("#4a4f55"))
		canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"{document.page}")

	title = net.defuse(f"Site report: {found['host']}")
	document = SimpleDocTemplate(stream, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm, title=title, author="", creator="", producer="")
	document.build(story, onFirstPage=foot, onLaterPages=foot)
	return stream.getvalue()
