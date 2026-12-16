"""Where addresses are, from files on this computer: the free DB-IP Lite databases (country, city, ASN) in the MMDB format.

The files are found by what they contain, not by their names; of several months the newest counts. They are opened for each report and read
without mapping them into memory, so they can be replaced at any time, without a restart.
"""

import logging
import pathlib
import time

import maxminddb

from Products.SiteReport.net import clean

COUNTRY, CITY, ASN = "Country", "City", "ASN"
KINDS = (COUNTRY, CITY, ASN)
MOST_FILES = 50
CREDIT = {"text": "IP Geolocation by DB-IP", "url": "https://db-ip.com"}          # their licence (CC BY 4.0) asks for this link


def _files(folder):
	"""{kind: (built, path)}, the newest file of each kind. Raises OSError when the folder can't be read."""
	found = {}
	for path in sorted(p for p in pathlib.Path(folder).iterdir() if p.suffix == ".mmdb" and p.is_file())[-MOST_FILES:]:
		try:
			with maxminddb.open_database(path, maxminddb.MODE_FILE) as reader:
				about = reader.metadata()
			kind = next((k for k in KINDS if about.database_type.startswith(f"DBIP-{k}")), None)
			if kind and (kind not in found or about.build_epoch > found[kind][0]):
				found[kind] = (about.build_epoch, path)
		except Exception as exc:          # a damaged file can fail in any way; the others still count
			logging.getLogger("SiteReport").warning("location file %s can't be used: %s", path, exc)
	return found


def month(built):
	return time.strftime("%B %Y", time.gmtime(built))


def available(folder):
	"""[(kind, month)] of the files that are used."""
	found = _files(folder)
	return [(kind, month(found[kind][0])) for kind in KINDS if kind in found]


def _name(part):
	name = part.get("names", {}).get("en") if isinstance(part, dict) else None
	return clean(name, 80) if isinstance(name, str) else ""


def _place(entry):
	"""City, region and country as text; what is unknown or the same is left out."""
	regions = entry.get("subdivisions") or [None]
	parts = [_name(entry.get("city")), _name(regions[0]), _name(entry.get("country"))]
	return ", ".join(dict.fromkeys(p for p in parts if p))


class Located:
	"""What the files say: places {address: text}, month of their file, systems {address: (number, owner)}."""

	def __init__(self):
		self.places, self.month, self.systems = {}, "", {}


def look_up(folder, addresses):
	"""Never raises: without usable files the report just has no location."""
	result = Located()
	if not folder:
		return result
	try:
		files = _files(folder)
		for kind in (CITY, COUNTRY, ASN):
			if kind not in files or kind == COUNTRY and len(result.places) == len(addresses):
				continue
			with maxminddb.open_database(files[kind][1], maxminddb.MODE_FILE) as reader:
				for address in addresses:
					entry = reader.get(address)
					if not isinstance(entry, dict):
						continue
					if kind == ASN:
						number, owner = entry.get("autonomous_system_number"), entry.get("autonomous_system_organization")
						if isinstance(number, int) and number > 0:
							result.systems[address] = (f"AS{number}", clean(owner, 100) if isinstance(owner, str) else "")
					elif address not in result.places and _place(entry):
						result.places[address] = _place(entry)
						result.month = result.month or month(files[kind][0])
	except Exception as exc:
		logging.getLogger("SiteReport").warning("the location files in %s can't be used: %s", folder, exc)
	return result
