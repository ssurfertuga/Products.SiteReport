"""Location files: which are used, and what the report says. The files are made here, with made-up places."""

import ipaddress
import pathlib
import tempfile

import sites
from Products.SiteReport import locations
from test_report import Base

DECEMBER, NOVEMBER = 1796092800, 1793500800
SIX = "2606:4700:20::1"


def encode(value):
	"""A value in the MMDB format."""
	def control(kind, size):
		extra = b"" if size < 29 else bytes([size - 29]) if size < 285 else (size - 285).to_bytes(2, "big")
		size = size if size < 29 else 29 if size < 285 else 30
		return (bytes([kind << 5 | size]) if kind < 8 else bytes([size, kind - 7])) + extra

	if isinstance(value, dict):
		return control(7, len(value)) + b"".join(encode(k) + encode(v) for k, v in value.items())
	if isinstance(value, list):
		return control(11, len(value)) + b"".join(encode(v) for v in value)
	if isinstance(value, str):
		return control(2, len(value.encode())) + value.encode()
	raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
	return control(9 if len(raw) > 4 else 6, len(raw)) + raw


def write(path, kind, entries, built=DECEMBER):
	"""An MMDB file with one entry for each address."""
	nodes, data = [[None, None]], b""
	for address, entry in entries.items():
		ip = ipaddress.ip_address(address)
		bits, node = f"{int(ip):0128b}", 0
		for bit in bits[:-1]:
			if nodes[node][int(bit)] is None:
				nodes.append([None, None])
				nodes[node][int(bit)] = len(nodes) - 1
			node = nodes[node][int(bit)]
		nodes[node][int(bits[-1])] = ("data", len(data))
		data += encode(entry)
	count = len(nodes)
	number = lambda r: count if r is None else count + 16 + r[1] if isinstance(r, tuple) else r
	tree = b"".join(number(r).to_bytes(3, "big") for node in nodes for r in node)
	about = {
		"binary_format_major_version": 2, "binary_format_minor_version": 0, "build_epoch": built, "database_type": kind, "description": {"en": "Test"},
		"ip_version": 6, "languages": ["en"], "node_count": count, "record_size": 24,
	}
	pathlib.Path(path).write_bytes(tree + bytes(16) + data + b"\xab\xcd\xefMaxMind.com" + encode(about))


def named(name):
	return {"names": {"en": name, "de": "anders"}}


CITY = {"city": named("Sample Town"), "subdivisions": [named("North")], "country": named("Utopia")}


class Files(Base):
	def setUp(self):
		folder = tempfile.TemporaryDirectory()
		self.addCleanup(folder.cleanup)
		self.folder = pathlib.Path(folder.name)

	def write(self, name, *args, **options):
		write(self.folder / name, *args, **options)

	def report(self, https=None, **options):
		return self.check(https or sites.answer(), folder=str(self.folder), **options)

	def test_all_files(self):
		self.write("a.mmdb", "DBIP-City-Lite", {sites.PUBLIC: CITY})
		self.write("b.mmdb", "DBIP-Country-Lite", {sites.PUBLIC: {"country": named("Wrong")}, SIX: {"country": named("Elsewhere")}})
		self.write("c.mmdb", "DBIP-ASN-Lite (compat=GeoLite2-ASN)", {sites.PUBLIC: {"autonomous_system_number": 64500, "autonomous_system_organization": "Big Hosting"}})
		self.assertEqual(locations.available(self.folder), [("Country", "December 2026"), ("City", "December 2026"), ("ASN", "December 2026")])
		found = locations.look_up(str(self.folder), [sites.PUBLIC, SIX, "2606:4700:20::2"])
		self.assertEqual(found.places, {sites.PUBLIC: "Sample Town, North, Utopia", SIX: "Elsewhere"})
		result = self.report()
		rows = self.rows(result, "network")
		self.assertEqual((rows["Location"]["value"], rows["Location"]["source"]), ("Sample Town, North, Utopia", "estimate from DB-IP, December 2026"))
		self.assertEqual((rows["Network owner"]["value"], rows["Network owner"]["source"]), ("Big Hosting (AS64500)", "from DB-IP"))
		self.assertFalse([r for r in result["records"] if "cymru" in r["name"]])
		self.assertEqual(result["credit"], locations.CREDIT)

	def test_service_in_front(self):
		self.write("a.mmdb", "DBIP-City-Lite", {sites.PUBLIC: CITY})
		rows = self.rows(self.report(sites.answer(headers=["Server: cloudflare"])), "network")
		self.assertIn("with Cloudflare in front, the server itself can be elsewhere", rows["Location"]["source"])

	def test_several_places(self):
		self.write("a.mmdb", "DBIP-Country-Lite", {sites.PUBLIC: {"country": named("Utopia")}, "93.184.215.15": {"country": named("Utopia")}, SIX: {"country": named("Elsewhere")}})
		rows = self.rows(self.report(dns={"site.example": [sites.PUBLIC, "93.184.215.15", SIX]}), "network")
		self.assertEqual(rows["Location"]["value"], f"Utopia ({sites.PUBLIC}, 93.184.215.15); Elsewhere ({SIX})")

	def test_newest_file_counts(self):
		self.write("a.mmdb", "DBIP-Country-Lite", {sites.PUBLIC: {"country": named("New")}})
		self.write("z.mmdb", "DBIP-Country-Lite", {sites.PUBLIC: {"country": named("Old")}}, built=NOVEMBER)
		self.assertEqual(locations.look_up(str(self.folder), [sites.PUBLIC]).places, {sites.PUBLIC: "New"})

	def test_without_files(self):
		result = self.check(sites.answer())
		self.assertNotIn("Location", self.rows(result, "network"))
		self.assertIsNone(result["credit"])
		with self.assertLogs("SiteReport", "WARNING"):
			self.assertEqual(locations.look_up("/does/not/exist", [sites.PUBLIC]).places, {})

	def test_damaged_files(self):
		self.write("good.mmdb", "DBIP-City-Lite", {sites.PUBLIC: CITY})
		whole = (self.folder / "good.mmdb").read_bytes()
		(self.folder / "text.mmdb").write_text("no database")
		(self.folder / "empty.mmdb").write_bytes(b"")
		(self.folder / "cut.mmdb").write_bytes(whole[:-30])
		(self.folder / "folder.mmdb").mkdir()
		self.write("other.mmdb", "Something-Else", {sites.PUBLIC: CITY})
		with self.assertLogs("SiteReport", "WARNING"):
			self.assertEqual(locations.available(self.folder), [("City", "December 2026")])
		marker = whole.rindex(b"\xab\xcd\xefMaxMind.com")
		(self.folder / "good.mmdb").write_bytes(b"\xff" * marker + whole[marker:])          # the index is nonsense
		with self.assertLogs("SiteReport", "WARNING"):
			self.assertEqual(self.report()["state"], "done")

	def test_odd_entries(self):
		self.write("a.mmdb", "DBIP-City-Lite", {sites.PUBLIC: {"city": "text", "subdivisions": [], "country": named("<b>Utopia</b>\n")}})
		self.write("b.mmdb", "DBIP-ASN-Lite", {sites.PUBLIC: {"autonomous_system_number": "x"}})
		found = locations.look_up(str(self.folder), [sites.PUBLIC])
		self.assertEqual((len(found.places), found.systems), (1, {}))
		self.assertNotIn("\n", found.places[sites.PUBLIC])
