"""Questions to the domain name system (DNS), through the name servers this computer uses."""

import threading

import dns.exception
import dns.flags
import dns.name
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.reversename

from Products.SiteReport.net import SiteError
from Products.SiteReport.net import clean

SECONDS = 5                  # for one question
MOST = 50                    # records kept of one answer


class ServerFailure(SiteError):
	"""The name servers answered that they failed (SERVFAIL). Those that verify signatures say this when the signatures are wrong, but not only then."""


class Found:
	"""One answer: the records, the name they belong to (another one after a CNAME), and whether they are signed and verified."""

	def __init__(self, owner="", records=(), secure=False):
		self.owner, self.records, self.secure = owner, list(records)[:MOST], secure

	def __bool__(self):
		return bool(self.records)


def query(name, kind, seconds, verify=True):
	"""The answer to one question; SiteError when no name server can tell. Nothing found is an empty answer, not an error."""
	resolver = dns.resolver.Resolver()
	resolver.lifetime = seconds
	resolver.timeout = min(2.0, seconds)
	resolver.use_edns(0, dns.flags.DO, 1232)
	resolver.flags = dns.flags.RD | dns.flags.AD | (0 if verify else dns.flags.CD)
	try:
		answer = resolver.resolve(dns.name.from_text(name), kind, raise_on_no_answer=False, search=False)
	except dns.resolver.NXDOMAIN:
		return Found()
	except dns.resolver.NoNameservers as exc:
		responses = [error[4] for error in exc.kwargs.get("errors", ()) if len(error) > 4 and error[4] is not None]
		if any(response.rcode() == dns.rcode.SERVFAIL for response in responses):
			raise ServerFailure("the name servers failed to answer") from None
		raise SiteError("the name servers gave no answer") from None
	except (dns.exception.DNSException, OSError, UnicodeError, ValueError):
		raise SiteError("the name servers gave no answer") from None
	return Found(answer.canonical_name.to_text(omit_final_dot=True).lower(), answer.rrset or (), bool(answer.response.flags & dns.flags.AD))


def verified(ask, name, kind, found):
	"""Whether the signatures of this answer were verified. Some name servers, such as systemd-resolved, pass that on only when they needn't verify themselves."""
	if found.secure or not found:
		return found.secure
	try:
		return ask(name, kind, verify=False).secure
	except SiteError:
		return False


def text(record):
	"""A TXT record as one text."""
	return b"".join(record.strings).decode("utf-8", "replace")


def host(name):
	"""A name inside a record, without its final dot; '' for the root."""
	return clean(name.to_text(omit_final_dot=True).lower(), 260).strip(".")


def reverse(address):
	return dns.reversename.from_address(address).to_text(omit_final_dot=True)


def parents(name):
	"""The name and the names above it, without the last level: a.b.example, b.example."""
	labels = name.split(".")
	return [".".join(labels[i:]) for i in range(len(labels) - 1)]


class Names:
	"""The questions of one report. They are remembered for the ZMI."""

	def __init__(self, budget):
		self._budget = budget
		self._lock = threading.Lock()
		self._asked = {}

	def ask(self, name, kind, verify=True, seconds=SECONDS):
		try:
			found = query(name, kind, self._budget.left(seconds), verify)
		except SiteError as exc:
			self._remember(name, kind, str(exc))
			raise
		self._remember(name, kind, "\n".join(clean(record.to_text(), 1000) for record in found.records) or "nothing")
		return found

	def _remember(self, name, kind, answer):
		with self._lock:
			self._asked[(name, kind)] = answer

	def asked(self):
		"""[{"name", "type", "answer"}], sorted."""
		with self._lock:
			return [{"name": clean(name, 260), "type": kind, "answer": answer} for (name, kind), answer in sorted(self._asked.items())]

	def texts(self, name, start):
		"""The TXT records of a name that begin with this tag, such as v=spf1."""
		found = [text(record).strip() for record in self.ask(name, "TXT").records]
		return [t for t in found if t.lower().startswith(start) and t[len(start):len(start) + 1] in ("", " ", ";", "\t")]

	def domain(self, name):
		"""The domain a host belongs to: the nearest name above it, or itself, with a zone of its own."""
		for candidate in parents(name):
			found = self.ask(candidate, "SOA")
			if found and found.owner == candidate:
				return candidate
		return name
