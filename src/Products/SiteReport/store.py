"""Reports kept in the ZODB: one object inside the Site Report object holds them all."""

import json
import logging
import zlib

import transaction
from BTrees.OOBTree import OOBTree
from persistent import Persistent
from ZODB.POSException import ConflictError
from ZODB.POSException import POSKeyError

from Products.SiteReport import report as reports

TRIES = 5


def summary(report, kept=False):
	"""What the list of reports needs, so that it doesn't have to load them."""
	return {
		"host": report["host"], "name": report["name"], "state": report["state"], "error": report["error"], "created": report["created"], "seconds": report["seconds"],
		"problems": sum(row["rating"] == reports.PROBLEM for section in report["sections"] for row in section["rows"]), "kept": kept,
	}


class StoredReport(Persistent):
	"""One report, compressed."""

	def __init__(self, report):
		self._data = zlib.compress(json.dumps(report).encode())

	def read(self):
		return json.loads(zlib.decompress(self._data))


class ReportStore(Persistent):
	"""The reports by key, and their summaries."""

	_hosts = None                # host -> key of its newest finished report; None in stores made before 1.1.0

	def __init__(self):
		self._reports = OOBTree()
		self._summaries = OOBTree()
		self._hosts = OOBTree()

	def _index(self, key):
		"""Remember the newest finished report of each host."""
		if self._hosts is None:
			self._hosts = OOBTree()
			for old in self._summaries:
				self._index(old)
		found = self._summaries[key]
		if found["state"] == reports.DONE:
			other = self._summaries.get(self._hosts.get(found["host"], ""))
			if other is None or other["created"] <= found["created"]:
				self._hosts[found["host"]] = key

	def newest(self, host):
		"""The newest finished report of a host, or None."""
		if self._hosts is not None:
			return self.get(self._hosts.get(host, ""))
		found = [(s["created"], key) for key, s in self._summaries.items() if s["host"] == host and s["state"] == reports.DONE]
		return self.get(max(found)[1]) if found else None

	def add(self, items, most, kept=False):
		"""Take over [(key, report)]. kept: moved by hand, never deleted automatically. Of the others, only the newest stay."""
		for key, report in items:
			self._reports[key] = StoredReport(report)
			self._summaries[key] = summary(report, kept)
			self._index(key)
		others = sorted((s["created"], key) for key, s in self._summaries.items() if not s["kept"])
		self.remove([key for _created, key in others[:max(0, len(others) - most)]])

	def keep(self, keys):
		for key in keys:
			if key in self._summaries and not self._summaries[key]["kept"]:
				self._summaries[key] = {**self._summaries[key], "kept": True}

	def get(self, key):
		found = self._reports.get(key) if isinstance(key, str) else None
		return found.read() if found is not None else None

	def summaries(self):
		return list(self._summaries.items())

	def remove(self, keys):
		for key in keys:
			self._reports.pop(key, None)
			found = self._summaries.pop(key, None)
			if found is not None and self._hosts is not None and self._hosts.get(found["host"]) == key:
				del self._hosts[found["host"]]

	def clear(self):
		self._reports.clear()
		self._summaries.clear()
		self._hosts = OOBTree()


def newest(database, oid, host):
	"""The newest finished report of a host in the Site Report object with this oid, or None. From a thread without a request; changes nothing."""
	manager = transaction.TransactionManager()
	manager.begin()
	connection = database.open(manager)
	try:
		saved = connection.get(oid).saved_reports()
		return saved.newest(host) if saved is not None else None
	except Exception:
		logging.getLogger("SiteReport").exception("the earlier report could not be read")
		return None
	finally:
		manager.abort()
		connection.close()


def save(database, oid, items, most):
	"""Move reports into the Site Report object with this oid, from a thread without a request: with a connection and a transaction of its own.

	True when that is done.
	"""
	for attempt in range(TRIES):
		manager = transaction.TransactionManager()
		manager.begin()
		connection = database.open(manager)
		try:
			connection.get(oid).saved_reports(create=True).add(items, most)
			manager.get().note("SiteReport: reports moved from memory")
			manager.commit()
			return True
		except POSKeyError:            # the Site Report was deleted, and its reports with it
			return True
		except ConflictError:
			if attempt == TRIES - 1:
				logging.getLogger("SiteReport").warning("reports could not be moved from memory into the object; trying again later")
		except Exception:
			logging.getLogger("SiteReport").exception("reports could not be moved from memory into the object; trying again later")
			return False
		finally:
			manager.abort()
			connection.close()
	return False
