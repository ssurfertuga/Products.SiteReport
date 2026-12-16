"""Where a site is, who runs its network, and its domain."""

from Products.SiteReport import names
from Products.SiteReport import net
from Products.SiteReport.net import SiteError
from Products.SiteReport.net import clean

SIGNED, UNSIGNED, BROKEN, UNVERIFIED = "signed", "unsigned", "broken", "unverified"
MOST_ADDRESSES = 4


def autonomous_system(ask, address):
	"""The number of the network in the routing of the internet, such as AS64500; '' if unknown. From Team Cymru's free list in the DNS."""
	turned = names.reverse(address).removesuffix(".in-addr.arpa").removesuffix(".ip6.arpa")
	found = ask(f"{turned}.{'origin6' if ':' in address else 'origin'}.asn.cymru.com", "TXT", seconds=2)
	number = names.text(found.records[0]).split("|")[0].split() if found else []
	return f"AS{number[0]}" if number and number[0].isdecimal() and len(number[0]) < 11 else ""


def points_back(ask, address):
	"""The names an address points back to."""
	return [names.host(r.target) for r in ask(names.reverse(address), "PTR").records]


def signature(ask, domain):
	"""Whether the domain is signed (DNSSEC), and whether the signatures are right.

	They count as wrong only with proof: the name servers fail, twice, to answer the simplest question, and answer it when asked not to verify.
	No answer to another question proves nothing: some name servers don't pass on DS and DNSKEY well.
	"""
	try:
		own = ask(domain, "SOA")
	except names.ServerFailure:
		if ask(domain, "SOA", verify=False):
			try:
				ask(domain, "SOA")
			except names.ServerFailure:
				return BROKEN
		raise
	if names.verified(ask, domain, "SOA", own):
		return SIGNED
	try:
		signed = ask(domain, "DS")
	except SiteError:
		signed = ask(domain, "DS", verify=False)
	return UNVERIFIED if signed else UNSIGNED


def authorities(ask, host):
	"""(name, issuers) of the CAA records that apply to a host: the nearest ones upwards; ('', []) without any."""
	for name in names.parents(host):
		found = ask(name, "CAA")
		if found:
			issuers = [clean(r.value.decode("ascii", "replace").split(";")[0], 100) for r in found.records if r.tag.lower() == b"issue"]
			return name, list(dict.fromkeys(i or "nobody" for i in issuers))
	return "", []


def name_servers(ask, domain):
	return sorted(names.host(r.target) for r in ask(domain, "NS").records)


def public_addresses(host):
	"""The addresses of another host a record names; empty when it has none or they aren't public: that difference is nobody's business."""
	try:
		return net.resolve(net.check_host(host))
	except SiteError:
		return []
