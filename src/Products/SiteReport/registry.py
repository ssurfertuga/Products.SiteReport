"""What the registries of domains and addresses publish (RDAP, the successor of whois). Of a domain's holder only the name is read, a person's too;
never an address, a telephone number or a mail address. Networks: only names of organisations."""

import datetime
import ipaddress
import json
import re
import threading
import time

from Products.SiteReport import net
from Products.SiteReport import tls
from Products.SiteReport.net import SiteError
from Products.SiteReport.net import clean

DIRECTORY = "https://data.iana.org/rdap/{}.json"           # which registry answers for which ending or address: dns, ipv4, ipv6
DAY = 86400
REGISTRAR_SECONDS = 5
HIDDEN = re.compile(r"redact|not disclosed|undisclosed|non-?public|data protected|statutory masking|\bgdpr\b|^(n/?a|none|private|hidden|unknown|-|\.)$", re.I)
SERVICE = re.compile(r"privacy|private|proxy|domain protection|whois ?guard|withheld|identity protect|anonymi[sz]", re.I)

_directories = {}
_lock = threading.Lock()


class Silent(SiteError):
	"""The registry publishes nothing this way."""


def fetch_json(url, budget, agent):
	"""The object at an address, None when there is none. The certificate of the registry must be valid."""
	answers, problem = net.follow(url, budget, agent, context=tls.trust_context())
	if answers[-1].status == 404:
		return None
	if problem or answers[-1].status != 200:
		raise SiteError("the registry gives no answer now")
	try:
		data = json.loads(answers[-1].body)
	except (ValueError, RecursionError):
		raise SiteError("the registry's answer could not be read") from None
	if not isinstance(data, dict):
		raise SiteError("the registry's answer could not be read")
	return data


def _services(kind, budget, agent):
	"""{ending or address range: address of its registry}, read once a day."""
	with _lock:
		known = _directories.get(kind)
		if known and time.time() - known["read"] < DAY:
			return known["services"]
	data = fetch_json(DIRECTORY.format(kind), budget, agent) or {}
	services = {}
	try:
		for parts, addresses in data["services"]:
			secure = [a for a in addresses if a.startswith("https://")]
			for part in parts:
				if secure:
					services[part.lower() if kind == "dns" else ipaddress.ip_network(part)] = secure[0].rstrip("/") + "/"
	except (KeyError, TypeError, ValueError, AttributeError):
		raise SiteError("the directory of registries could not be read") from None
	with _lock:
		_directories[kind] = {"read": time.time(), "services": services}
	return services


def _items(data, name):
	"""The objects in a list of the answer; whatever else is there is skipped."""
	found = data.get(name)
	return [item for item in found if isinstance(item, dict)] if isinstance(found, list) else []


def _date(value):
	try:
		date = datetime.datetime.fromisoformat(value)
	except (TypeError, ValueError):
		return None
	return date if date.tzinfo else date.replace(tzinfo=datetime.UTC)


def _cards(data, role):
	"""The text fields of everybody with this role."""
	for entity in _items(data, "entities"):
		roles, card = entity.get("roles"), entity.get("vcardArray")
		if isinstance(roles, list) and role in roles and isinstance(card, list) and len(card) > 1 and isinstance(card[1], list):
			yield {f[0]: f[3] for f in card[1] if isinstance(f, list) and len(f) > 3 and isinstance(f[0], str) and isinstance(f[3], str)}


def _organisation(data, role, certain=False):
	"""The name of the organisation with this role. certain: only when the registry says that it is one, and not a person."""
	for fields in _cards(data, role):
		if fields.get("fn") and (not certain or fields.get("kind", "").lower() == "org"):
			return clean(fields["fn"], 120)
	return ""


class Holder:
	"""Who registered a domain. name: a person, an organisation or both; '' with hidden or problem saying why."""

	def __init__(self, name="", hidden=False, problem=""):
		self.name, self.hidden, self.problem = name, hidden, problem
		self.service = bool(SERVICE.search(name))          # probably a company that stands in for the real holder


def _holder(data):
	cards = list(_cards(data, "registrant"))
	for fields in cards:
		names = [clean(fields.get(field, ""), 120) for field in ("fn", "org")]
		names = list(dict.fromkeys(name for name in names if name and not HIDDEN.search(name)))
		if names:
			return Holder(", ".join(names))
	return Holder(hidden=bool(cards))


def _holder_from_registrar(data, budget, agent):
	"""Most registries leave the holder to the registrar, and say where it answers."""
	address = next((link["href"] for link in _items(data, "links") if link.get("rel") == "related" and isinstance(link.get("href"), str) and link["href"].startswith("https://")), "")
	if not address:
		return Holder()
	try:
		answer = fetch_json(address, net.Budget(budget.left(REGISTRAR_SECONDS), budget.refusals), agent)
	except SiteError as exc:
		return Holder(problem=f"the registrar's service: {exc}")
	return _holder(answer or {})


def look_up(domain, budget, agent):
	"""{"holder", "registrar", "registered", "expires", "status"} of a domain; Silent when its registry publishes nothing."""
	ending = domain.rsplit(".", 1)[-1]
	address = _services("dns", budget, agent).get(ending)
	if address is None:
		raise Silent(f"the registry of .{net.show_host(ending)} doesn't publish this (no RDAP)")
	data = fetch_json(f"{address}domain/{domain}", budget, agent)
	if data is None:
		raise Silent("the registry doesn't know this name as a registered domain")
	dates = {e["eventAction"]: _date(e.get("eventDate")) for e in _items(data, "events") if isinstance(e.get("eventAction"), str)}
	status = data.get("status")
	holder = _holder(data)
	if not holder.name:
		asked = _holder_from_registrar(data, budget, agent)
		holder = asked if asked.name or asked.hidden or not holder.hidden else holder
	return {
		"holder": holder,
		"registrar": _organisation(data, "registrar"), "registered": dates.get("registration"), "expires": dates.get("expiration"),
		"status": [clean(s, 60).lower() for s in status if isinstance(s, str)][:20] if isinstance(status, list) else [],
	}


def look_up_address(address, budget, agent):
	"""{"owner", "name", "country", "range"} of the network an address belongs to."""
	ip = ipaddress.ip_address(address)
	services = _services(f"ipv{ip.version}", budget, agent)
	network = max((n for n in services if ip in n), key=lambda n: n.prefixlen, default=None)
	data = fetch_json(f"{services[network]}ip/{ip}", budget, agent) if network is not None else None
	if data is None:
		raise Silent("no registry knows the network of this address")

	def text(name):
		return clean(data.get(name), 80) if isinstance(data.get(name), str) else ""

	first, last = text("startAddress").split("/")[0], text("endAddress").split("/")[0]
	return {
		"owner": _organisation(data, "registrant", certain=True), "name": text("name"), "country": text("country").upper(),
		"range": f"{first} to {last}" if first and last else "",
	}
