"""Reports run in a few threads of their own: no Zope thread waits for another site. They stay in memory first; later they move into the object.

Everything here belongs to one Zope process. After a restart the reports in memory are gone, and behind a load balancer each process has its own.
"""

import functools
import ipaddress
import secrets
import threading
import time
from collections import OrderedDict
from collections import deque

from Products.SiteReport import report

IDLE_SECONDS = 20
TIDY_SECONDS = 30            # how often reports are looked through for those that move
RETRY_SECONDS = 300
HOUR = 3600
LINK_SECONDS = 900           # how long an entered link is kept for the button that follows it
MOST_LINKS = 500
PER_RECIPIENT = 3            # emails to one address in an hour
BUSY = (report.WAITING, report.RUNNING)


class Busy(Exception):
	"""No new check now. The message is shown to the user."""


def visitor_key(address):
	"""One visitor: an IPv4 address, or the /64 network of an IPv6 address."""
	try:
		ip = ipaddress.ip_address(address)
	except ValueError:
		return address or "unknown"
	if ip.version == 6 and ip.ipv4_mapped is None:
		return str(ipaddress.ip_network((ip, 64), strict=False))
	return str(getattr(ip, "ipv4_mapped", None) or ip)


class Runner:
	"""The threads, the saved reports and the counters of one Site Report object."""

	def __init__(self):
		self._lock = threading.Condition()
		self._reports = OrderedDict()        # key -> report; the oldest first
		self._queue = deque()
		self._workers = self._idle = 0
		self._visits = {}                    # visitor -> times of the checks in the last hour
		self._total = deque()
		self._mails = deque()                # (time, visitor, recipient) of the emails of the last hour
		self._moved = {}                     # host -> (key, created) of its newest report that moved into the object
		self._links = OrderedDict()          # token -> (time, link), only in memory
		self._pdfs = deque()                 # (time, visitor) of the PDF files of the last hour
		self._settings = self._save = self._find = None
		self._tidying = False

	def start(self, host, settings, visitor=None, again=False, save=None, find=None, link=""):
		"""The key of a report for the host: a saved one, or a new check. visitor None: no visitor limits.

		again: a new check although there is a report. A visitor still gets the report that is there when it is younger than again_after minutes.

		save([(key, report)], most) moves reports into the object and says whether that worked. find(host) gives the newest one from there, to compare with.
		link: follow this link and report on the last site; always a new check.
		"""
		now = time.time()
		with self._lock:
			self._save, self._find = save or self._save, find or self._find
			self._forget(now, settings)
			if link:
				found = None
			elif not again:
				found = self._newest(host, now - settings["keep"] * 60)
			elif any(r["host"] == host and r["state"] in BUSY and not r.get("link") for r in self._reports.values()):
				found = next(k for k, r in reversed(self._reports.items()) if r["host"] == host and r["state"] in BUSY and not r.get("link"))
			else:
				found = self._newest(host, now - settings["again_after"] * 60) if visitor is not None else None
			if found:
				return found
			if len(self._queue) >= settings["queue"]:
				raise Busy("many checks are waiting: please try again in a minute")
			if visitor is not None:
				self._count(visitor_key(visitor), now, settings)
			key = secrets.token_urlsafe(12)
			new = report.new(host)
			new["created"] = now
			if link:
				new["link"] = [host]
			self._reports[key] = new
			self._queue.append((key, host, dict(settings), link))
			if not self._idle and self._workers < settings["workers"]:
				self._workers += 1
				threading.Thread(target=self._work, name="SiteReport", daemon=True).start()
			self._lock.notify()
			if not self._tidying and self._save is not None:
				self._tidying = True
				threading.Thread(target=self._tidy, name="SiteReport tidy", daemon=True).start()
			return key

	def _newest(self, host, since):
		"""The key of the newest report of this host that didn't fail, in memory or moved; None when all are older."""
		found = [(r["created"], key) for key, r in self._reports.items() if r["host"] == host and r["state"] != report.FAILED and not r.get("link")]
		if host in self._moved:
			key, created = self._moved[host]
			found.append((created, key))
		created, key = max(found, default=(0, None))
		return key if created >= since else None

	def _count(self, visitor, now, settings):
		while self._total and self._total[0] < now - HOUR:
			self._total.popleft()
		if len(self._total) >= settings["per_hour"]:
			raise Busy("the limit for this hour is reached: please try again later")
		times = [t for t in self._visits.get(visitor, ()) if t >= now - HOUR]
		if len(times) >= settings["per_visitor"]:
			raise Busy("you have started many checks in the last hour: please try again later")
		self._visits[visitor] = times + [now]
		self._total.append(now)
		if len(self._visits) > 1000:
			self._visits = {v: t for v, t in self._visits.items() if t[-1] >= now - HOUR}

	def count_mail(self, visitor, recipient, settings):
		"""Count one email; Busy when a limit is reached. The recipient is any value that stands for the address."""
		now, visitor = time.time(), visitor_key(visitor)
		with self._lock:
			while self._mails and self._mails[0][0] < now - HOUR:
				self._mails.popleft()
			if len(self._mails) >= settings["mails_per_hour"]:
				raise Busy("the limit of emails for this hour is reached: please try again later")
			if sum(v == visitor for _time, v, _recipient in self._mails) >= settings["mails_per_visitor"]:
				raise Busy("you have sent many emails in the last hour: please try again later")
			if sum(r == recipient for _time, _visitor, r in self._mails) >= PER_RECIPIENT:
				raise Busy("this address got several reports in the last hour: please try again later")
			self._mails.append((now, visitor, recipient))

	def count_pdf(self, visitor, settings):
		"""Count one PDF file; Busy when a limit is reached."""
		now, visitor = time.time(), visitor_key(visitor)
		with self._lock:
			while self._pdfs and self._pdfs[0][0] < now - HOUR:
				self._pdfs.popleft()
			if len(self._pdfs) >= settings["pdfs_per_hour"]:
				raise Busy("the limit of PDF files for this hour is reached: please try again later")
			if sum(v == visitor for _time, v in self._pdfs) >= settings["pdfs_per_visitor"]:
				raise Busy("you have made many PDF files in the last hour: please try again later")
			self._pdfs.append((now, visitor))

	def _due(self, now, settings):
		"""The finished reports that have been in memory long enough, or are too many."""
		finished = [(key, r) for key, r in self._reports.items() if r["state"] not in BUSY]
		surplus = len(self._reports) - settings["most"]
		return [item for number, item in enumerate(finished) if number < surplus or item[1]["created"] <= now - settings["keep"] * 60]

	def _forget(self, now, settings):
		self._settings = settings
		self._moved = {host: moved for host, moved in self._moved.items() if moved[1] >= now - settings["keep"] * 60}
		if self._save is None:                                # nowhere to move them
			for key, _report in self._due(now, settings):
				del self._reports[key]
		for key in list(self._reports)[:max(0, len(self._reports) - settings["most"] * 2)]:          # moving fails for a long time
			del self._reports[key]

	def _tidy(self):
		"""Move the reports that are due, until none is left in memory."""
		pause = TIDY_SECONDS
		while True:
			time.sleep(pause)
			with self._lock:
				self._forget(time.time(), self._settings)
				if not self._reports:
					self._tidying = False
					return
				due, save, most = self._due(time.time(), self._settings), self._save, self._settings["stored"]
			pause = TIDY_SECONDS
			if due:
				if save(due, most):
					self.moved([key for key, _report in due])
				else:
					pause = RETRY_SECONDS

	def _work(self):
		while True:
			with self._lock:
				self._idle += 1
				end = time.monotonic() + IDLE_SECONDS
				while not self._queue and time.monotonic() < end:
					self._lock.wait(max(0.01, end - time.monotonic()))
				self._idle -= 1
				if not self._queue:
					self._workers -= 1
					return
				key, host, settings, link = self._queue.popleft()
			report.run(host, settings, functools.partial(self._publish, key), link, self.earlier)

	def earlier(self, host):
		"""The newest finished report of a host, from memory or from the object; None without one."""
		with self._lock:
			found = [r for r in self._reports.values() if r["host"] == host and r["state"] == report.DONE]
			find = self._find
		if found:
			return max(found, key=lambda r: r["created"])
		return find(host) if find is not None else None

	def keep_link(self, link):
		"""A token for an entered link, so that its address needn't appear anywhere."""
		now, token = time.time(), secrets.token_urlsafe(12)
		with self._lock:
			self._links[token] = (now, link)
			while len(self._links) > MOST_LINKS or next(iter(self._links.values()))[0] < now - LINK_SECONDS:
				self._links.popitem(last=False)
		return token

	def link(self, token):
		"""The link of a token; '' when it is gone."""
		with self._lock:
			kept, link = self._links.get(token, (0, "")) if isinstance(token, str) else (0, "")
			return link if kept >= time.time() - LINK_SECONDS else ""

	def _publish(self, key, changes):
		"""Replace the report by a changed copy: whoever reads the old one is never disturbed."""
		with self._lock:
			if key in self._reports:
				self._reports[key] = {**self._reports[key], **changes}

	def get(self, key, settings):
		with self._lock:
			self._forget(time.time(), settings)
			return self._reports.get(key) if isinstance(key, str) else None

	def all(self, settings):
		"""[(key, report)], the newest first."""
		with self._lock:
			self._forget(time.time(), settings)
			return list(reversed(self._reports.items()))

	def moved(self, keys):
		"""These reports are in the object now. The same site still isn't checked again before the time is over."""
		with self._lock:
			for key in keys:
				found = self._reports.pop(key, None)
				if found is not None and found["state"] != report.FAILED and not found.get("link") and found["created"] >= self._moved.get(found["host"], ("", 0))[1]:
					self._moved[found["host"]] = (key, found["created"])

	def remove(self, keys):
		with self._lock:
			for key in keys:
				self._reports.pop(key, None)
			self._moved = {host: moved for host, moved in self._moved.items() if moved[0] not in keys}

	def clear(self):
		with self._lock:
			self._reports.clear()
			self._queue.clear()
			self._links.clear()
			self._moved.clear()


_runners = {}
_runners_lock = threading.Lock()


def runner(identity):
	with _runners_lock:
		return _runners.setdefault(identity, Runner())
