"""How a domain receives mail, and how well it is protected against mail in its name. Only DNS and the published policy: no mail server is contacted."""

import re

from Products.SiteReport import names
from Products.SiteReport import net
from Products.SiteReport import network
from Products.SiteReport import tls
from Products.SiteReport.net import SiteError
from Products.SiteReport.net import clean

UNUSABLE = "unusable"
SPF_QUESTIONS = 10           # more make an SPF record invalid (RFC 7208)


def receivers(ask, domain):
	"""[(preference, host)], the first choice first. A host '' means: this domain takes no mail."""
	return sorted((r.preference, names.host(r.exchange)) for r in ask(domain, "MX").records)


def tags(record):
	"""The parts of a record such as v=DMARC1; p=reject."""
	pairs = (part.split("=", 1) for part in record.split(";") if "=" in part)
	return {name.strip().lower(): clean(value, 300) for name, value in pairs}


def spf(resolver, domain):
	"""{"records", "end", "questions"}: end is what happens to other senders (-, ~, ?, + or ''), questions how many DNS questions it takes."""
	records = resolver.texts(domain, "v=spf1")
	if len(records) != 1:
		return {"records": records, "end": "", "questions": 0}
	end, questions, waiting, seen = "", 0, [(domain, records[0], True)], {domain}
	while waiting and questions <= SPF_QUESTIONS:
		name, record, main = waiting.pop(0)
		for term in record.lower().split()[1:]:
			found = re.match(r"([-+~?]?)(all|include|a|mx|ptr|exists|redirect)(?:[:=/](\S*))?$", term)
			if not found:
				continue
			sign, kind, target = found.groups()
			if kind == "all":
				end = (sign or "+") if main else end
				continue
			questions += 1
			if questions > SPF_QUESTIONS:
				break
			if kind not in ("include", "redirect") or kind == "redirect" and re.search(r"\s[-+~?]?all(\s|$)", record.lower()):
				continue
			if not target or "%" in target or target in seen:
				continue
			seen.add(target)
			try:
				more = resolver.texts(net.check_host(target), "v=spf1")
			except SiteError:
				continue
			if len(more) == 1:
				waiting.append((target, more[0], main and kind == "redirect"))
	return {"records": records, "end": end, "questions": questions}


def dmarc(resolver, domain):
	"""{"records", "policy", "from"}: the policy that applies to the domain, its own or that of a domain above it."""
	for name in names.parents(domain):
		records = resolver.texts(f"_dmarc.{name}", "v=dmarc1")
		if records:
			found = tags(records[0])
			policy = found.get("p", "") if name == domain else found.get("sp") or found.get("p", "")
			return {"records": records, "policy": policy.lower(), "reports": bool(found.get("rua")), "from": name}
	return {"records": [], "policy": "", "reports": False, "from": ""}


def strict_transport(resolver, domain, budget, agent):
	"""(mode, problem) of the domain's MTA-STS policy: enforce, testing, none; '' without one, UNUSABLE when it is announced but can't be read."""
	if not resolver.texts(f"_mta-sts.{domain}", "v=stsv1"):
		return "", ""
	try:
		answer = net.get(f"https://mta-sts.{domain}/.well-known/mta-sts.txt", budget, agent, context=tls.trust_context())
	except SiteError as exc:
		return UNUSABLE, str(exc)
	found = re.search(r"^mode:[ \t]*(enforce|testing|none)[ \t]*\r?$", answer.body[:65536].decode("utf-8", "replace"), re.M)
	if answer.status != 200 or not found:
		return UNUSABLE, "the policy file is missing or wrong"
	return found.group(1), ""


def pinned(ask, hosts):
	"""[(host, has a DANE record, its answer is signed and verified)] for the first mail servers."""
	result = []
	for host in hosts[:4]:
		name = f"_25._tcp.{host}"
		found = ask(name, "TLSA")
		result.append((host, bool(found), names.verified(ask, name, "TLSA", found)))
	return result


def unreachable(hosts):
	"""The mail servers without a public address."""
	return [host for host in hosts[:6] if not network.public_addresses(host)]
