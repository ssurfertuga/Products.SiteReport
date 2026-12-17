"""Building a report: what is checked, in which order, and what is said about it.

A report is plain data: {"host", "name", "state", "started", "seconds", "error", "sections": [...], "answers": [...], "records": [...], "credit": {...}, "link": [...]}.
link: the sites on the way, when the report was made by following a link.
answers (headers) and records (DNS) are the raw values, for the ZMI. credit {"text", "url"}: a link that must be shown with the report, or None.
A section: {"id", "title", "rows"}. A row: {"name", "value", "rating", "advice", "certainty", "source"}, all of them text.
"""

import re
import time
from http import HTTPStatus

from Products.SiteReport import changes
from Products.SiteReport import http3
from Products.SiteReport import known
from Products.SiteReport import links
from Products.SiteReport import lists
from Products.SiteReport import locations
from Products.SiteReport import mail
from Products.SiteReport import names
from Products.SiteReport import net
from Products.SiteReport import network
from Products.SiteReport import page as pages
from Products.SiteReport import quantum
from Products.SiteReport import registry
from Products.SiteReport import security
from Products.SiteReport import servers
from Products.SiteReport import sharing
from Products.SiteReport import signs
from Products.SiteReport import technology
from Products.SiteReport import tls
from Products.SiteReport.net import clean
from Products.SiteReport.rows import GOOD
from Products.SiteReport.rows import IMPROVE
from Products.SiteReport.rows import INFO
from Products.SiteReport.rows import PROBLEM
from Products.SiteReport.rows import days
from Products.SiteReport.rows import days_until
from Products.SiteReport.rows import row
from Products.SiteReport.rows import section
from Products.SiteReport.rows import settled
from Products.SiteReport.rows import unknown
from Products.SiteReport.together import Together

WAITING, RUNNING, DONE, FAILED = "waiting", "running", "done", "failed"
HALF_YEAR = 180 * 86400
HSTS, UNENCRYPTED = "Only encrypted (HSTS)", "Unencrypted address"
ORDER = (signs.ID, "link", changes.ID, "overview", "network", "servers", "encryption", "certificate", "chain", "mail", "security", "sharing", "technology")
MAX_RAW = 40000              # characters of raw values kept for the ZMI
LOOKUPS = 8                  # questions to name servers and registries at the same time
PLACES = {
	servers.EDGE: "In front of everything", servers.FRONT: "Web server or proxy", servers.APP: "Application server",
	servers.SOFTWARE: "Application", servers.LANGUAGE: "Language", servers.SYSTEM: "System",
}


def new(host):
	return {"host": host, "name": net.show_host(host), "state": WAITING, "started": 0.0, "seconds": 0.0, "error": "", "sections": [], "answers": [], "records": [], "credit": None, "link": [], "texts": changes.TEXTS}


def _status(answer):
	try:
		phrase = HTTPStatus(answer.status).phrase
	except ValueError:
		phrase = answer.reason
	return f"{answer.status} {phrase}".strip()


def raw_answers(answers):
	"""The headers for the ZMI, at most MAX_RAW characters in all: a site can't fill the ZODB through them. Values of cookies are left out."""
	left, result = MAX_RAW, []
	for answer in answers:
		headers = []
		for name, value in answer.headers:
			if name.lower() in ("set-cookie", "set-cookie2"):
				cookie, _semicolon, attributes = value.partition(";")
				value = f"{cookie.split('=', 1)[0]}=…;{attributes}"
			left -= len(name) + len(value)
			if left < 0:
				headers.append(("…", "more headers were left out"))
				break
			headers.append((name, value))
		result.append({"url": clean(answer.url, 500), "status": _status(answer), "address": answer.address, "headers": headers})
	return result


def raw_records(records):
	"""The DNS records for the ZMI, within the same limit."""
	left, result = MAX_RAW, []
	for record in records:
		left -= sum(len(value) for value in record.values())
		if left < 0:
			break
		result.append(record)
	return result


def overview(answers, problem, page):
	last = answers[-1]
	rows = [row("Final address", last.url, GOOD if last.secure else PROBLEM, "" if last.secure else "The site is not encrypted. Offer it over https.")]
	if len(answers) > 1:
		steps = " → ".join([a.url for a in answers])
		rows.append(row("Redirects", steps, INFO if len(answers) < 4 else IMPROVE, "" if len(answers) < 4 else "Each redirect costs time. Lead visitors to the final address in one step."))
	if problem:
		rows.append(row("Problem", problem, PROBLEM, "Check where the site redirects to."))
	if net.refuses(last):
		rows.append(row("Answer", _status(last), INFO, "", "", f"{net.REFUSES}; visitors with a browser may see it"))
	else:
		rows.append(row("Answer", _status(last), GOOD if last.status < 400 else PROBLEM, "" if last.status < 400 else "The start page answers with an error, at least for this check. Some sites refuse automatic visitors."))
	if last.status >= 400:
		rows += [unknown(name, net.unreadable(last)) for name in ("Title", "Description", "Language", "Character set")]
		return section("overview", "Overview", [*rows, _first_answer(answers)])
	rows.append(row("Title", page.title or "none", INFO if page.title else IMPROVE, "" if page.title else "Give the page a title: browsers and search engines show it."))
	rows.append(row("Description", page.description or "none", INFO if page.description else IMPROVE, "" if page.description else "Add a description: search engines often show it below the title."))
	rows.append(row("Language", page.lang or "not stated", INFO if page.lang else IMPROVE, "" if page.lang else "State the language in the html tag: screen readers and translators need it."))
	if page.charset:
		rows.append(row("Character set", page.charset.upper(), INFO))
	return section("overview", "Overview", [*rows, _first_answer(answers)])


def _first_answer(answers):
	return row("First answer after", f"{answers[0].milliseconds} ms", INFO, "", "", "measured once, from this server, with the name lookup and the connection")


def server_section(answer, chain):
	found = chain.ordered()
	rows = []
	shown = [f.name for f in found if f.place != servers.SYSTEM]
	if shown:
		rows.append(row("From the visitor inwards", " → ".join(shown), INFO))
	if not any(f.place in (servers.EDGE, servers.FRONT) for f in found):
		rows.append(row(PLACES[servers.FRONT], "not shown", INFO, "", servers.HIDDEN, "the answer doesn't name it"))
	for f in found:
		exact = bool(servers.VERSION.search(f.version)) and f.place != servers.EDGE
		rows.append(row(PLACES[f.place], f.label(), IMPROVE if exact else INFO, "The exact version is visible. Hide it: attackers look for known weaknesses of versions." if exact else "", f.certainty, f.source))
	if not any(f.place in (servers.APP, servers.SOFTWARE, servers.LANGUAGE) for f in found):
		rows.append(row("What is behind it", "not shown", INFO, "", servers.HIDDEN, "nothing in the answer tells"))
	rows.append(row("Address that answered", answer.address, INFO))
	return section("servers", "Servers", rows)


def _forward_secret(version, cipher):
	return version == "TLS 1.3" or cipher.startswith(("ECDHE", "DHE"))


def _certificate_rows(found):
	if not found.chain:
		return [row("Certificate", "could not be read", PROBLEM)]
	cert, rows = found.chain[0], []
	left = cert.days_left()
	soon = min(14.0, cert.lifetime() / 4)
	value = f"{cert.starts:%Y-%m-%d} to {cert.ends:%Y-%m-%d}"
	if left < 0:
		rows.append(row("Valid", f"{value}, expired", PROBLEM, "Renew the certificate now: browsers warn visitors."))
	elif left < soon:
		rows.append(row("Valid", f"{value}, {days(left)} left", IMPROVE, "Renew the certificate soon, and check that the automatic renewal works."))
	else:
		rows.append(row("Valid", f"{value}, {days(left)} left", GOOD))
	rows.append(row("Issued for", cert.subject or (cert.names[0] if cert.names else "no name"), INFO))
	if cert.names:
		more = f" and {len(cert.names) - 12} more" if len(cert.names) > 12 else ""
		rows.append(row("Names", ", ".join(cert.names[:12]) + more, INFO))
	rows.append(row("Issuer", cert.issuer or "not stated", INFO))
	if cert.validation:
		rows.append(row("Checked by the issuer", {"domain": "control of the domain", "organisation": "the organisation", "person": "the person", "extended": "the organisation, extended check"}[cert.validation], INFO))
	weak = cert.key_kind == "RSA" and cert.key_bits < 2048 or cert.key_kind == "DSA" or cert.key_kind == "EC" and cert.key_bits < 224
	rows.append(row("Key", cert.key or "could not be read", PROBLEM if weak else GOOD if cert.key_kind else INFO, "The key is too weak. Use at least RSA with 2048 bits or an elliptic curve with 256." if weak else ""))
	if cert.signature:
		old = cert.signature in ("SHA1", "MD5")
		rows.append(row("Signature", cert.signature, PROBLEM if old else GOOD, "This method is broken. Get a new certificate." if old else ""))
	if cert.transparency:
		rows.append(row("Certificate Transparency", f"recorded in {cert.transparency} public logs", GOOD))
	rows.append(row("Serial number", cert.serial, INFO))
	rows.append(row("SHA-256 fingerprint", cert.fingerprint, INFO))
	return rows


def _hsts(answer):
	value = answer.header("Strict-Transport-Security") if answer is not None else ""
	if not value:
		return row(HSTS, "not set", IMPROVE, "Send the Strict-Transport-Security header: browsers then never use the unencrypted address.")
	age = re.search(r'max-age\s*=\s*"?(\d{1,12})', value, re.I)
	seconds = int(age.group(1)) if age else 0
	if seconds < HALF_YEAR:
		return row(HSTS, value, IMPROVE, f"Set max-age to at least half a year: 180 days are {HALF_YEAR} seconds.")
	return row(HSTS, value, GOOD)


def _redirect(host, plain, problem):
	if plain is None:
		return row(UNENCRYPTED, f"does not answer ({problem})", INFO)
	target = plain.header("Location") if plain.status in (301, 302, 303, 307, 308) else ""
	if target.lower().startswith("https://"):
		permanent = plain.status in (301, 308)
		return row(UNENCRYPTED, f"redirects to {clean(target, 200)} ({plain.status})", GOOD if permanent else IMPROVE, "" if permanent else "Use a permanent redirect, 301 or 308.")
	if target:
		return row(UNENCRYPTED, f"redirects to {clean(target, 200)}", IMPROVE, "Redirect straight to https.")
	if plain.status >= 400:
		return row(UNENCRYPTED, f"answers {_status(plain)}", INFO)
	return row(UNENCRYPTED, "shows the site without encryption", PROBLEM, "Redirect every http address to https.")


def quantum_row(step):
	name = "Post-quantum key exchange"
	found, why = settled(step)
	if found is None:
		return unknown(name, why)
	if found:
		return row(name, f"offered ({quantum.NAME})", GOOD)
	return row(name, "not offered", INFO, "Optional today: it protects recorded traffic from future quantum computers. Current web servers with OpenSSL 3.5 or newer offer it.")


def encryption(host, found, first, plain, plain_problem, strong):
	rows = []
	if found.other_name:
		rows.append(row("Trusted", "the issuer is recognised, but the certificate is for a name, not for this address", INFO, "", "", "normal for an address; check the website by its name"))
	elif found.trusted:
		rows.append(row("Trusted", "yes", GOOD, "", "", f"the chain ends in {found.root.subject}" if found.root else ""))
	elif found.trusted is None:
		rows.append(row("Trusted", "not checked", INFO, "", "", found.problem))
	else:
		rows.append(row("Trusted", f"no: {found.problem}", PROBLEM, "Browsers warn visitors. Install a valid certificate with its complete chain."))
	rows.append(row("Connection", f"{found.version}, {found.cipher}, {found.bits} bits", GOOD if found.version in ("TLS 1.2", "TLS 1.3") else PROBLEM, "", "", f"checked with {net.show_host(host)}"))
	secret = _forward_secret(found.version, found.cipher)
	rows.append(row("Forward secrecy", "yes" if secret else "no", GOOD if secret else IMPROVE, "" if secret else "Prefer ciphers with ECDHE: recorded traffic then stays secret even if the key is stolen later."))
	modern = [name for name in ("TLS 1.3", "TLS 1.2") if found.accepts.get(name) == tls.YES]
	old = [name for name in ("TLS 1.1", "TLS 1.0") if found.accepts.get(name) == tls.YES]
	unknown = [name for name, state in found.accepts.items() if state == tls.UNKNOWN]
	if not modern:
		rows.append(row("Current versions", "none", PROBLEM, "Offer TLS 1.2 and 1.3."))
	else:
		best = "TLS 1.3" in modern or "TLS 1.3" in unknown
		rows.append(row("Current versions", " and ".join(modern), GOOD if best else IMPROVE, "" if best else "Offer TLS 1.3 too: it is faster and safer."))
	rows.append(row("Outdated versions", " and ".join(old) + " still accepted" if old else "refused" if not {"TLS 1.1", "TLS 1.0"} & set(unknown) else "could not be checked",
		IMPROVE if old else INFO if {"TLS 1.1", "TLS 1.0"} & set(unknown) else GOOD, "Switch off TLS 1.0 and 1.1." if old else ""))
	rows.append(quantum_row(strong))
	rows.append(row("HTTP/2", "offered" if found.http2 else "not offered", GOOD if found.http2 else IMPROVE, "" if found.http2 else "HTTP/2 loads pages with many files faster."))
	rows.append(_redirect(host, plain, plain_problem))
	rows.append(_hsts(first))
	return section("encryption", "Encryption (SSL/TLS)", rows), section("certificate", "Certificate", _certificate_rows(found)), section("chain", "Certificate chain", _chain_rows(found))


def _chain_rows(found):
	rows = []
	certificates = list(found.chain)
	sent = {c.fingerprint for c in certificates}
	if found.root is not None and found.root.fingerprint not in sent:
		certificates.append(found.root)
	for number, cert in enumerate(certificates):
		kind = "Site" if number == 0 else "Root" if cert.self_signed else "Intermediate"
		expired = cert.days_left() < 0
		where = "sent by the server" if cert.fingerprint in sent else "from the list of recognised issuers, not sent by the server"
		rows.append(row(kind, f"{cert.subject or 'no name'}; issued by {cert.issuer or 'unknown'}; {cert.key}; until {cert.ends:%Y-%m-%d}", PROBLEM if expired and number == 0 else INFO, "", "", where))
	if found.trusted and len(found.chain) == 1 and found.root is not None and found.chain[0].issuer != found.root.subject:
		rows.append(row("Completeness", "the server sends only its own certificate", IMPROVE, "Send the intermediate certificate too: some programs can't find it themselves."))
	return rows


def _location_rows(located, chain):
	"""One row for the places of the addresses; none without location files."""
	if not located.places:
		return []
	places = {}
	for address, place in located.places.items():
		places.setdefault(place, []).append(address)
	value = next(iter(places)) if len(places) == 1 else "; ".join(f"{place} ({', '.join(found)})" for place, found in places.items())
	front = next((f.name for f in chain.ordered() if f.place == servers.EDGE), "")
	source = f"estimate from DB-IP, {located.month}" + (f"; with {front} in front, the server itself can be elsewhere" if front else "")
	return [row("Location", value, INFO, "", "", source)]


def _address_rows(steps, located, chain):
	"""What is known about the addresses themselves."""
	back = []
	for address, step in steps["back"].items():
		found, why = settled(step)
		back.append(f"{address}: {', '.join(found[:3]) or 'no name' if found is not None else 'could not be checked'}")
	rows = [row("Points back to", "; ".join(back), INFO, "", "", "reverse DNS")]
	rows.extend(_location_rows(located, chain))
	rows.extend(_operator_rows(steps, located))
	return rows


def network_section(addresses, domain, steps, located, chain):
	rows = []
	for version, name in ((4, "IPv4 addresses"), (6, "IPv6 addresses")):
		own = [a for a in addresses if (":" in a) == (version == 6)]
		if own:
			rows.append(row(name, ", ".join(own[:12]), GOOD if version == 6 else INFO))
		elif version == 6:
			rows.append(row(name, "none", IMPROVE, "Offer the site over IPv6 too: some visitors have no IPv4 address of their own any more."))
	rows.extend(_address_rows(steps, located, chain))
	rows.append(row("Domain", net.show_host(domain), INFO))
	found, why = settled(steps["name_servers"])
	if found is None:
		rows.append(unknown("Name servers", why))
	else:
		few = len(found) < 2
		rows.append(row("Name servers", ", ".join(found[:12]) or "none", IMPROVE if few else GOOD, "Use at least two: if the only one fails, the domain is gone." if few else ""))
	found, why = settled(steps["signature"])
	rows.append({
		network.SIGNED: row("DNSSEC", "signed, and the signatures are right", GOOD),
		network.UNVERIFIED: row("DNSSEC", "signed", GOOD, "", "", "the name servers of this computer didn't verify the signatures"),
		network.UNSIGNED: row("DNSSEC", "not signed", IMPROVE, "Switch on DNSSEC: it stops others from faking the answers about your domain."),
		network.BROKEN: row("DNSSEC", "the signatures are wrong", PROBLEM, "Many visitors can't reach the domain. Correct the DS record at the registrar, or remove it."),
	}.get(found) or unknown("DNSSEC", why))
	found, why = settled(steps["registry"])
	if found is None:
		rows.append(row("Registration", "not available", INFO, "", "", why))
	else:
		rows.extend(_registration_rows(found))
	return section("network", "Network", rows)


def _operator_rows(steps, located):
	rows, seen = [], set()
	for address, step in steps["operators"].items():
		found, why = settled(step)
		name = "Network owner, IPv6" if ":" in address else "Network owner"
		number, owner = located.systems.get(address) or (settled(steps["systems"][address])[0], "")
		if found is None:
			rows.append(row(name, f"{owner} ({number})", INFO, "", "", "from DB-IP") if owner else unknown(name, why))
			continue
		value = found["owner"] or found["name"] or "not stated"
		if (value, number) not in seen:
			details = [f"addresses {found['range']}" if found["range"] else "", f"registered in {found['country']}" if found["country"] else ""]
			rows.append(row(name, f"{value} ({number})" if number else value, INFO, "", "", ", ".join(d for d in details if d)))
		seen.add((value, number))
	return rows


def _holder_row(holder):
	if holder.name:
		return row("Registered by", holder.name, INFO, "", "", "probably a privacy service that stands in for the real holder" if holder.service else "")
	if holder.problem:
		return unknown("Registered by", holder.problem)
	return row("Registered by", "hidden by the registry or the registrar" if holder.hidden else "not stated", INFO)


def _registration_rows(found):
	rows = [_holder_row(found["holder"]), row("Registrar", found["registrar"] or "not stated", INFO)]
	if found["registered"]:
		rows.append(row("Registered", f"{found['registered']:%Y-%m-%d}", INFO))
	if found["expires"]:
		left = days_until(found["expires"])
		value = f"{found['expires']:%Y-%m-%d}"
		if left < 0:
			rows.append(row("Expires", f"{value}, expired", PROBLEM, "Renew the domain now, or somebody else can register it."))
		elif left < 30:
			rows.append(row("Expires", f"{value}, {days(left)} left", IMPROVE, "Renew the domain soon, or check that the automatic renewal is on."))
		else:
			rows.append(row("Expires", f"{value}, {days(left)} left", GOOD))
	if any("transfer prohibited" in s for s in found["status"]):
		rows.append(row("Transfer lock", "on", GOOD))
	elif found["status"]:
		rows.append(row("Transfer lock", "not shown", INFO, "Ask the registrar for the transfer lock: it makes stealing the domain harder."))
	return rows


def caa_row(step):
	found, why = settled(step)
	if found is None:
		return unknown("Allowed issuers (CAA)", why)
	name, issuers = found
	if not name:
		return row("Allowed issuers (CAA)", "not set", INFO, "A CAA record in the DNS names the only issuers that may make certificates for the domain.")
	return row("Allowed issuers (CAA)", ", ".join(issuers[:10]) or "not limited", GOOD if issuers else INFO, "", "", f"set at {net.show_host(name)}")


def mail_section(domain, steps):
	rows = [row("Domain", net.show_host(domain), INFO)]
	found, why = settled(steps["receivers"])
	hosts = [host for _preference, host in found or [] if host]
	if found is None:
		rows.append(unknown("Mail servers (MX)", why))
	elif hosts:
		missing, _why = settled(steps["unreachable"])
		shown = ", ".join(f"{host} ({preference})" for preference, host in found[:8] if host)
		if missing:
			rows.append(row("Mail servers (MX)", shown, PROBLEM, f"No public address was found for {', '.join(missing)}: correct or remove it."))
		else:
			rows.append(row("Mail servers (MX)", shown, GOOD, "", "", "the lower number is tried first"))
	else:
		rows.append(row("Mail servers (MX)", "none: the domain says that it takes no mail" if found else "none", GOOD if found else INFO))
	rows.append(_spf_row(*settled(steps["spf"]), bool(hosts)))
	rows.append(_dmarc_row(*settled(steps["dmarc"]), domain))
	rows.append(row("DKIM", "can't be checked", INFO, "", "", "its name in the DNS is only known from a received mail"))
	if hosts:
		rows.extend(_transport_rows(steps))
	return section("mail", "Mail", rows)


def _spf_row(found, why, takes_mail):
	name = "Allowed senders (SPF)"
	if found is None:
		return unknown(name, why)
	records = found["records"]
	if not records:
		return row(name, "not set", IMPROVE, "Publish an SPF record that names your mail servers." if takes_mail else "If the domain sends no mail, publish the TXT record: v=spf1 -all")
	value = clean(records[0], 400)
	if len(records) > 1:
		return row(name, f"{len(records)} records", PROBLEM, "Keep only one: with more, receivers ignore them all.")
	if found["questions"] > mail.SPF_QUESTIONS:
		return row(name, value, PROBLEM, "It needs more than 10 DNS questions, so receivers may ignore it. Remove senders you no longer use.")
	if found["end"] == "+":
		return row(name, value, PROBLEM, "It allows everybody. End it with -all or ~all.")
	if found["end"] in ("-", "~"):
		return row(name, value, GOOD)
	return row(name, value, IMPROVE, "It doesn't say what to do with other senders. End it with -all or ~all.")


def _dmarc_row(found, why, domain):
	name = "Faked mail (DMARC)"
	if found is None:
		return unknown(name, why)
	records = found["records"]
	if not records:
		return row(name, "not set", IMPROVE, "Publish a DMARC record: it tells receivers what to do with mail that only pretends to come from you.")
	source = f"set at {net.show_host(found['from'])}" if found["from"] != domain else ""
	value = clean(records[0], 400)
	if len(records) > 1:
		return row(name, f"{len(records)} records", PROBLEM, "Keep only one: with more, receivers ignore them all.", "", source)
	if found["policy"] in ("reject", "quarantine"):
		return row(name, value, GOOD, "", "", source)
	if found["policy"] == "none":
		return row(name, value, IMPROVE, "It only watches. When the reports show no problems, change the policy to quarantine or reject.", "", source)
	return row(name, value, PROBLEM, "The policy (p=) is missing or wrong.", "", source)


def _transport_rows(steps):
	rows = []
	pins, why = settled(steps["pinned"])
	with_pin = [host for host, has, _secure in pins or [] if has]
	if pins is None:
		dane = unknown("Encrypted delivery (DANE)", why)
	elif with_pin:
		verified = all(secure for _host, has, secure in pins if has)
		dane = row("Encrypted delivery (DANE)", f"set for {', '.join(with_pin)}", GOOD if verified else INFO, "", "", "" if verified else "works only when the mail server's domain is signed with DNSSEC; that could not be confirmed")
	else:
		dane = row("Encrypted delivery (DANE)", "not set", INFO)
	found, why = settled(steps["strict_transport"])
	mode, problem = found or ("", "")
	name = "Encrypted delivery (MTA-STS)"
	if found is None:
		rows.append(unknown(name, why))
	elif mode == mail.UNUSABLE:
		rows.append(row(name, "announced, but not usable", IMPROVE, "Check the file .well-known/mta-sts.txt on the host mta-sts of the domain, and its certificate.", "", problem))
	elif mode == "enforce":
		rows.append(row(name, "on", GOOD))
	elif mode:
		rows.append(row(name, {"testing": "only testing", "none": "switched off"}[mode], IMPROVE, "Change the mode to enforce when the reports show no problems."))
	else:
		rows.append(row(name, "not set", INFO if with_pin else IMPROVE, "" if with_pin else "Set up MTA-STS or DANE: without them, an attacker on the way can switch off the encryption of mail to you."))
	rows.append(dane)
	found, why = settled(steps["reports"])
	rows.append(unknown("Reports on delivery (TLS-RPT)", why) if found is None else row("Reports on delivery (TLS-RPT)", "on" if found else "not set", GOOD if found else INFO))
	return rows


def _ask_about_addresses(addresses, located, resolver, start, budget):
	ask = resolver.ask
	firsts = [found[0] for found in ([a for a in addresses if ":" not in a], [a for a in addresses if ":" in a]) if found]
	return {
		"back": {a: start(network.points_back, ask, a) for a in addresses[:network.MOST_ADDRESSES]},
		"operators": {a: start(registry.look_up_address, a, budget, net.USER_AGENT) for a in firsts},
		"systems": {a: start(network.autonomous_system, ask, a) for a in firsts if a not in located.systems},
	}


def _ask_about(host, addresses, located, resolver, lookups, budget, agent):
	"""Start all questions about the host, its domain and its mail. ({name: step}, domain)."""
	ask, start = resolver.ask, lookups.start
	try:
		domain = resolver.domain(host)
	except net.SiteError:
		domain = host
	steps = {
		**_ask_about_addresses(addresses, located, resolver, start, budget),
		"name_servers": start(network.name_servers, ask, domain), "signature": start(network.signature, ask, domain), "registry": start(registry.look_up, domain, budget, net.USER_AGENT),
		"caa": start(network.authorities, ask, host),
		"spf": start(mail.spf, resolver, domain), "dmarc": start(mail.dmarc, resolver, domain), "reports": start(resolver.texts, f"_smtp._tls.{domain}", "v=tlsrptv1"),
		"strict_transport": start(mail.strict_transport, resolver, domain, budget, agent),
	}

	def receivers():
		found = mail.receivers(ask, domain)
		hosts = [name for _preference, name in found if name]
		steps["unreachable"] = start(mail.unreachable, hosts)
		steps["pinned"] = start(mail.pinned, ask, hosts)
		return found

	steps["receivers"] = start(receivers)
	return steps, domain


class _StartPage:
	"""The answers over https and http, or why there are none."""

	def __init__(self, host, budget, agent, together):
		self._host, self._budget, self._agent, self._together = host, budget, agent, together
		self._secure = together.start(net.follow, f"{net.origin('https', host)}/", budget, agent)
		self._unencrypted = together.start(net.get, f"{net.origin('http', host)}/", budget, agent, body=False)

	def wait(self):
		self.first = self.plain = None
		self.answers, self.problem, self.plain_problem, trouble = [], "", "", ""
		try:
			self.answers, self.problem = self._secure.result()
			self.first = self.answers[0]
		except net.Refused:
			raise
		except net.SiteError as exc:
			trouble = str(exc)
		try:
			self.plain = self._unencrypted.result()
		except net.SiteError as exc:
			self.plain_problem = str(exc)
		if not self.answers:
			if self.plain is None:
				raise net.SiteError(trouble)
			self.answers, self.problem = self._together.start(net.follow, f"{net.origin('http', self._host)}/", self._budget, self._agent).result()

	def raw(self):
		return raw_answers(([self.plain] if self.plain is not None and self.first is not None else []) + self.answers)


def _fact(found):
	"""A row without judgement: what a website should have says nothing about a bare address."""
	return {**found, "rating": INFO, "advice": ""}


def build_address(address, budget, settings, publish, way):
	"""Check a public address: where it is, whose it is, and what its web server answers."""
	agent = settings["agent"]
	with Together(LOOKUPS) as lookups:
		for step in [lookups.start(network.public_addresses, domain) for domain in budget.refusals.domains]:
			budget.refusals.add_addresses(step.result())          # a refused site can't be checked by its address either
	budget.refusals.check(address, [address])
	located = locations.look_up(settings.get("locations", ""), [address])
	resolver = names.Names(budget)
	chain = servers.Chain()
	with Together(LOOKUPS) as lookups, Together() as together:
		steps = _ask_about_addresses([address], located, resolver, lookups.start, budget)
		start = _StartPage(address, budget, agent, together)
		certificate = together.start(tls.inspect, address, budget, together)
		strong = together.start(quantum.offered, address, budget)
		parts, raw = [], []
		try:
			start.wait()
		except net.SiteError as exc:
			parts.append(section("overview", "Overview", [row("Web server", "does not answer on ports 80 and 443", INFO, "", "", str(exc))]))
		else:
			last = start.answers[-1]
			page = pages.read(last)
			chain, raw = servers.analyse(last, page), start.raw()
			found = [_fact(r) for r in overview(start.answers, start.problem, page)["rows"] if r["rating"] != IMPROVE]
			parts += [section("overview", "Overview", found), server_section(last, chain)]
		rows = [row("Address", address, INFO), *_address_rows(steps, located, chain)]
		parts.insert(1, section("network", "Network", rows))
		if way is not None:
			parts.insert(0, links.link_section(way))
		publish({"sections": list(parts), "answers": raw, "credit": _credit(located)})
		try:
			found = certificate.result()
			found.finish()
			secured = list(encryption(address, found, start.first, start.plain, start.plain_problem, strong))
			secured[0]["rows"] = [_fact(r) if r["name"] == UNENCRYPTED else r for r in secured[0]["rows"] if r["name"] != HSTS]          # browsers ignore HSTS for addresses
			parts += secured
		except net.SiteError as exc:
			parts.append(section("encryption", "Encryption (SSL/TLS)", [row("Encryption", str(exc), INFO, "", "", "some servers only answer when they are called by a name")]))
	publish({"sections": parts, "records": raw_records(resolver.asked())})


def _credit(located):
	return locations.CREDIT if located.places or located.systems else None


def build(host, settings, publish, way=None, earlier=None):
	"""Check the host. publish(changes) is called with finished parts; it returns nothing. Only plain data leaves this function.

	settings: "seconds", "agent", and optional ones: "locations", "refused", "known", "exempt" and those of lists.look_up. way: the links.Way that led here.
	earlier(host): an earlier report to compare with, or None.
	"""
	budget, agent = net.Budget(settings["seconds"], net.Refusals(settings.get("refused", ()))), settings["agent"]
	if net.as_address(host):
		build_address(host, budget, settings, publish, way)
		return
	addresses = net.resolve(host)          # before any question to others: a name that isn't public stays here
	budget.refusals.check(host, addresses)
	located = locations.look_up(settings.get("locations", ""), addresses[:network.MOST_ADDRESSES])
	resolver = names.Names(budget)
	ready = {}

	def show(*parts, **more):
		ready.update((part["id"], part) for part in parts)
		publish({"sections": [ready[name] for name in ORDER if name in ready], **more})

	with Together(LOOKUPS) as lookups, Together() as together:
		asked = lookups.start(_ask_about, host, addresses, located, resolver, lookups, budget, agent)
		start = _StartPage(host, budget, agent, together)
		certificate = together.start(tls.inspect, host, budget, together)
		strong = together.start(quantum.offered, host, budget)
		if way is not None:
			show(links.link_section(way))
		start.wait()
		answers = start.answers
		last = answers[-1]
		origin = net.origin("https" if last.secure else "http", last.host)
		contact = together.start(security.fetch_contact, origin, budget, agent)
		files = together.start(sharing.fetch_files, origin, budget, agent)
		reply = lookups.start(http3.answers, last.host, budget)
		record = lookups.start(http3.in_dns, resolver.ask, last.host)
		page = pages.read(last)
		unread = net.unreadable(last) or ("" if page.html else "the start page is not an HTML page")
		chain = servers.analyse(last, page)
		show(overview(answers, start.problem, page), server_section(last, chain), answers=start.raw())
		steps, domain = asked.result()
		known_names = known.parse(settings.get("known") or known.DEFAULT)
		named = lookups.start(lists.look_up, host, domain, settings, budget, {d for k in known_names for d in k.domains})
		show(network_section(addresses, domain, steps, located, chain), credit=_credit(located))
		facts = signs.Facts()
		facts.secure, facts.way, facts.refuses = False, way, bool(last.status in (403, 429) or net.refuses(last))
		facts.pages = [(last.url, page)] + ([(way.url, way.page)] if way is not None else [])
		try:
			found = certificate.result()
			found.finish()
			facts.secure, facts.trusted = True, found.trusted
			encrypted = list(encryption(host, found, start.first, start.plain, start.plain_problem, strong))
			encrypted[0]["rows"].append(caa_row(steps["caa"]))
		except net.SiteError as exc:
			encrypted = [section("encryption", "Encryption (SSL/TLS)", [
				row("Encryption", str(exc), PROBLEM, "Offer the site over https with a valid certificate."), _redirect(host, start.plain, start.plain_problem),
			])]
		show(*encrypted)
		show(security.security_section(answers, page, unread, contact), sharing.sharing_section(last, page, unread, files), technology.technology_section(last, page, unread, domain, chain, http3.http3_row(last, record, reply)))
		show(mail_section(domain, steps))
		registration, _why = settled(steps["registry"])
		facts.registered = registration["registered"] if registration else None
		receivers, _why = settled(steps["receivers"])
		facts.takes_mail = None if receivers is None else any(name for _preference, name in receivers)
		facts.reports = named.result()
		show(signs.warnings(host, domain, known_names, settings.get("exempt", ()), facts))
	old = earlier(host) if earlier is not None else None
	if old is not None and old.get("texts") == changes.TEXTS:
		show(changes.changes(old, list(ready.values())))
	publish({"records": raw_records(resolver.asked())})


def run(host, settings, publish, link="", earlier=None):
	"""build() with its state, time and errors. Never raises. link: an address to follow first, from net.parse_entry; the report is then about the last site on the way."""
	import logging

	started = time.monotonic()
	publish({"state": RUNNING, "started": time.time()})
	way = None
	try:
		if link:
			try:
				way = links.follow(link, net.Budget(min(links.SECONDS, settings["seconds"]), net.Refusals(settings.get("refused", ()))), settings["agent"])
			except net.SiteError as exc:
				raise net.SiteError(f"the link could not be opened: {exc}") from None
			host = way.hosts[-1]
			publish({"host": host, "name": net.show_host(host), "link": list(way.hosts)})
		build(host, settings, publish, way, earlier)
		end = {"state": DONE}
	except net.SiteError as exc:
		end = {"state": FAILED, "error": str(exc)}
	except Exception:
		logging.getLogger("SiteReport").exception("report for %s", host)
		end = {"state": FAILED, "error": "an unexpected error; the details are in this server's log"}
	end["seconds"] = round(time.monotonic() - started, 1)
	publish(end)
