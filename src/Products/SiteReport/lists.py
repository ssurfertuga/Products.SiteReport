"""Public lists of reported phishing sites: downloaded to this server and looked up here, so that no checked name is sent to anybody.

Each list is one text file in a folder: a first line about the copy, then one name on each line. Nothing is downloaded before somebody chooses a list.
"""

import hashlib
import json
import logging
import os
import pathlib
import re
import threading
import time
from email.utils import formatdate

from Products.SiteReport import known
from Products.SiteReport import net
from Products.SiteReport import tls
from Products.SiteReport.net import SiteError

SOURCES = {
	"certpl": {"label": "the CERT Polska warning list", "url": "https://hole.cert.pl/domains/v2/domains.txt", "about": "https://cert.pl/en/warning-list/", "least": 10000},
	"metamask": {"label": "the MetaMask list (eth-phishing-detect)", "url": "https://raw.githubusercontent.com/MetaMask/eth-phishing-detect/main/src/config.json", "about": "https://github.com/MetaMask/eth-phishing-detect", "least": 10000},
}
HOUR, DAY = 3600, 86400
REFRESH = HOUR               # a copy older than this is renewed at the next check
PATIENCE = DAY               # a check waits for the new copy only when the old one is older than this
OLD = 3 * DAY                # then the report says so
RETRY = 600                  # after a failed download
MOST_BYTES = 32 * 1024 * 1024
MOST_NAMES = 2000000
SECONDS = 60
NAME = re.compile(r"(?=.{4,253}\Z)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})")
SHARED = frozenset(          # services where everybody can have a site: never bad as a whole, whatever a list says
	"github.io gitlab.io pages.dev workers.dev vercel.app netlify.app web.app firebaseapp.com herokuapp.com onrender.com blogspot.com wordpress.com weebly.com wixsite.com webflow.io"
	" framer.app square.site myshopify.com sites.google.com docs.google.com azurewebsites.net cloudfront.net r2.dev duckdns.org ngrok.io ipfs.io dweb.link bit.ly cutt.ly tinyurl.com t.co t.me".split()
)

_lock = threading.Lock()
_running, _tried = {}, {}


class Report:
	"""What one list says. copy: text about the copy on this server; '' when there is none."""

	def __init__(self, label, listed=False, copy=""):
		self.label, self.listed, self.copy = label, listed, copy


def own_id(url):
	return "own-" + hashlib.sha256(url.encode()).hexdigest()[:16]


def chosen(settings):
	"""{id: source} of the chosen lists."""
	found = {name: SOURCES[name] for name in settings.get("lists", ()) if name in SOURCES}
	for url in settings.get("own_lists", ()):
		host = url.split("/")[2]
		found[own_id(url)] = {"label": f"a list of {host}", "url": url, "about": url, "least": 1}
	return found


def names_in(body):
	"""The sites in a downloaded list: plain text, a hosts file, or the JSON of MetaMask. Addresses of single pages are left out: their site isn't bad as a whole."""
	text = body.decode("utf-8", "replace")
	if text.lstrip()[:1] in ("{", "["):
		try:
			data = json.loads(text)
		except (ValueError, RecursionError):
			raise ValueError("the file could not be read") from None
		lines = data.get("blacklist", ()) if isinstance(data, dict) else data
		lines = [line for line in lines if isinstance(line, str)] if isinstance(lines, list) else []
	else:
		lines = [re.sub(r"^(?:0\.0\.0\.0|127\.0\.0\.1|::1?)\s+", "", line.split("#", 1)[0].strip()) for line in text.splitlines()]
	found = set()
	for line in lines:
		name = line.strip().lower().rstrip(".")
		if len(name) > 253:
			continue
		if name and not name.isascii():
			try:
				name = name.encode("idna").decode("ascii")
			except UnicodeError:
				continue
		if NAME.fullmatch(name) and name not in SHARED:
			found.add(name)
			if len(found) > MOST_NAMES:
				raise ValueError("the list is too long")
	return found


def _path(folder, name):
	return pathlib.Path(folder) / f"sitereport-{name}.txt"


def about(folder, name):
	"""The first line of a copy: {"read", "count", "tag", "url"}; None without a usable copy. read: when it was last confirmed."""
	try:
		with open(_path(folder, name), encoding="ascii") as stream:
			found = json.loads(stream.readline(2000)[1:])
		return found if isinstance(found, dict) and isinstance(found.get("read"), (int, float)) and isinstance(found.get("count"), int) else None
	except (OSError, ValueError):
		return None


def _write(folder, name, head, rest):
	path = _path(folder, name)
	new = path.with_name(f"{path.name}.{os.getpid()}.new")
	try:
		with open(new, "wb") as stream:
			stream.write(b"#" + json.dumps(head).encode("ascii") + b"\n" + rest)
		os.replace(new, path)
	finally:
		new.unlink(missing_ok=True)


def _rest(folder, name):
	with open(_path(folder, name), "rb") as stream:
		stream.readline()
		return stream.read()


def download(folder, name, source, refused=()):
	"""Renew one copy. ValueError or OSError when that fails; the old copy then stays."""
	old = about(folder, name)
	old = old if old is not None and old.get("url") == source["url"] else None
	headers = []
	if old is not None:
		headers = [("If-None-Match", old["tag"])] if old.get("tag") else [("If-Modified-Since", formatdate(old["read"], usegmt=True))]
	budget = net.Budget(SECONDS, net.Refusals(refused))
	answer = net.get(source["url"], budget, net.USER_AGENT, context=tls.trust_context(), most=MOST_BYTES, headers=headers)
	now = time.time()
	if answer.status == 304 and old is not None:
		_write(folder, name, {**old, "read": now}, _rest(folder, name))
		return
	if answer.status != 200:
		raise SiteError(f"the server answered {answer.status}")
	if answer.size >= MOST_BYTES or len(answer.body) >= MOST_BYTES:
		raise SiteError("the file is too large")
	names = names_in(answer.body)
	least = max(source["least"], old["count"] // 2 if old is not None else 0)
	if len(names) < least:
		raise SiteError(f"only {len(names)} names were found, at least {least} were expected")
	tag = answer.header("ETag")
	tag = tag if re.fullmatch(r'(?:W/)?"[!#-~]{1,200}"', tag) else ""
	_write(folder, name, {"url": source["url"], "read": now, "count": len(names), "tag": tag}, ("\n" + "\n".join(sorted(names)) + "\n").encode("ascii"))


def _renew(key, folder, name, source, refused):
	try:
		download(folder, name, source, refused)
	except Exception as exc:          # whatever goes wrong, the old copy is still there
		logging.getLogger("SiteReport").warning("the list %s could not be renewed: %s", source["url"], exc)
	finally:
		with _lock:
			_running.pop(key).set()


def renew(folder, sources, refused=(), older=REFRESH):
	"""Start downloads of the copies that are older than this, each in a thread of its own. Returns the events to wait for."""
	events = {}
	for name, source in sources.items():
		key, found = (str(folder), name), about(folder, name)
		if found is not None and found.get("url") == source["url"] and time.time() - found["read"] < older:
			continue
		with _lock:
			if key in _running:
				events[name] = _running[key]
				continue
			if time.time() - _tried.get(key, 0) < RETRY:
				continue
			_tried[key] = time.time()
			events[name] = _running[key] = threading.Event()
		try:
			threading.Thread(target=_renew, args=(key, folder, name, source, refused), name="SiteReport list", daemon=True).start()
		except RuntimeError:          # no more threads now
			with _lock:
				_running.pop(key).set()
	return events


def _ask(folder, name, source, candidates):
	found = about(folder, name)
	if found is None:
		return Report(source["label"])
	data = _rest(folder, name)
	age = time.time() - found["read"]
	copy = f"copy of {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(found['read']))}" + (", which is old" if age > OLD else "")
	return Report(source["label"], any(f"\n{c}\n".encode("ascii") in data for c in candidates), copy)


def look_up(host, domain, settings, budget, never=()):
	"""[Report] of the chosen lists. A host counts as listed with its own name or that of its domain or anything between them. Never raises.

	never: names that are not bad as a whole, whatever a list says: the real domains of the known names.
	"""
	folder, sources = settings.get("lists_folder", ""), chosen(settings)
	if not folder or not sources:
		return []
	events = renew(folder, sources, settings.get("refused", ()))
	for name, event in events.items():
		found = about(folder, name)
		if found is None or time.time() - found["read"] > PATIENCE:
			try:
				event.wait(budget.left(15))
			except SiteError:
				break
	labels = host.split(".")
	between = [".".join(labels[i:]) for i in range(len(labels) - 1)]
	candidates = [c for c in between if c == host or known.inside(c, [domain])]
	result = []
	for name, source in sources.items():
		try:
			result.append(_ask(folder, name, source, [c for c in candidates if c not in SHARED and c not in never]))
		except OSError as exc:
			logging.getLogger("SiteReport").warning("the copy of %s can't be read: %s", source["url"], exc)
			result.append(Report(source["label"]))
	return result


def state(folder, sources):
	"""[text] about the copies, for the settings."""
	result = []
	for source, found in ((source, about(folder, name)) for name, source in sources.items()):
		if found is None or found.get("url") != source["url"]:
			result.append(f"{source['label']}: no copy yet")
		else:
			result.append(f"{source['label']}: {found['count']} names, {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(found['read']))}")
	return result
