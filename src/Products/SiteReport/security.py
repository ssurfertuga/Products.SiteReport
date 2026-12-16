"""How a site protects its visitors: security headers, cookies, unencrypted parts, security.txt."""

import datetime
import re
from email.utils import parsedate_to_datetime

from Products.SiteReport import net
from Products.SiteReport.net import clean
from Products.SiteReport.page import join
from Products.SiteReport.rows import GOOD
from Products.SiteReport.rows import IMPROVE
from Products.SiteReport.rows import INFO
from Products.SiteReport.rows import PROBLEM
from Products.SiteReport.rows import days
from Products.SiteReport.rows import days_until
from Products.SiteReport.rows import listed
from Products.SiteReport.rows import row
from Products.SiteReport.rows import section
from Products.SiteReport.rows import settled
from Products.SiteReport.rows import unknown

MOST_COOKIES = 15
SESSION = re.compile(r"sess|sid\b|sid$|auth|login|token|jwt|remember", re.I)
CROSS_SITE = re.compile(r"csrf|xsrf", re.I)                    # scripts must be able to read these
REFERRERS = ("no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url")


def directives(policy):
	"""{directive: [values]} of one Content-Security-Policy; the first of the same name counts."""
	found = {}
	for part in policy.split(";"):
		words = part.split()
		if words:
			found.setdefault(words[0].lower(), [w.lower() for w in words[1:]])
	return found


def _script_gaps(policy):
	"""Why a policy doesn't stop foreign scripts; empty when it does."""
	sources = policy.get("script-src", policy.get("default-src"))
	if sources is None:
		return ["it doesn't limit scripts"]
	gaps = []
	exact = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in sources)
	if "'unsafe-inline'" in sources and not exact:
		gaps.append("it allows scripts inside the page ('unsafe-inline')")
	if "'strict-dynamic'" not in sources and {"*", "https:", "http:", "data:"} & set(sources):
		gaps.append("it allows scripts from everywhere")
	return gaps


def _policy_rows(answer, page):
	sent = [directives(v) for v in answer.all("Content-Security-Policy")]
	policies = sent + [directives(v) for v in page.policies]
	name, rows = "Allowed content (CSP)", []
	if not policies:
		trial = bool(answer.header("Content-Security-Policy-Report-Only"))
		rows.append(row(name, "only watched, not enforced" if trial else "not set", IMPROVE, "Enforce the policy when its reports show no problems." if trial else "Send a Content-Security-Policy: if somebody manages to put foreign code into a page, browsers then refuse to run it."))
	else:
		gaps = min((_script_gaps(p) for p in policies), key=len)          # several policies: the browser obeys all of them
		rows.append(row(name, "set" if not gaps else f"set, but {' and '.join(gaps)}", IMPROVE if gaps else GOOD, "Name the allowed sources of scripts one by one, and use a nonce or hash for scripts inside the page." if gaps else ""))
	old = answer.header("X-Frame-Options").strip().lower()
	frames = next((p["frame-ancestors"] for p in sent if "frame-ancestors" in p), None)
	if frames is not None and "*" not in frames:
		rows.append(row("Shown inside other sites", "only where allowed (frame-ancestors)", GOOD))
	elif frames is None and old in ("deny", "sameorigin"):
		rows.append(row("Shown inside other sites", f"no (X-Frame-Options: {old.upper()})", GOOD))
	else:
		rows.append(row("Shown inside other sites", "possible", IMPROVE, "Send the policy frame-ancestors 'self': other sites then can't put yours in a frame and trick visitors into clicking."))
	return rows


def _header_rows(answer):
	rows = []
	right = answer.header("X-Content-Type-Options").strip().lower() == "nosniff"
	rows.append(row("File types", "browsers must not guess them (nosniff)" if right else "browsers may guess them", GOOD if right else IMPROVE, "" if right else "Send the header X-Content-Type-Options: nosniff."))
	known = [v.strip().lower() for value in answer.all("Referrer-Policy") for v in value.split(",") if v.strip().lower() in REFERRERS]
	if not known:
		rows.append(row("Address passed on to other sites", "left to the browser", INFO, "", "", "no Referrer-Policy; current browsers then pass on only the name of the site"))
	elif known[-1] in ("unsafe-url", "no-referrer-when-downgrade"):
		rows.append(row("Address passed on to other sites", f"completely ({known[-1]})", IMPROVE, "Use the Referrer-Policy strict-origin-when-cross-origin: addresses can contain private details."))
	else:
		rows.append(row("Address passed on to other sites", f"limited ({known[-1]})", GOOD))
	rights = answer.header("Permissions-Policy")
	rows.append(row("Camera, microphone, location", "limited (Permissions-Policy)" if rights else "not limited", GOOD if rights else INFO, "" if rights else "Optional: a Permissions-Policy switches off browser functions that the site doesn't need, also for embedded content."))
	outdated = [n for n in ("X-XSS-Protection", "Expect-CT", "Public-Key-Pins") if answer.header(n) and answer.header(n).strip() != "0"]
	if outdated:
		rows.append(row("Outdated headers", ", ".join(outdated), INFO, "Browsers ignore them now: they can be removed."))
	return rows


def cookie(value):
	"""(name, {attribute: value}) of a Set-Cookie header. The cookie's own value is never kept."""
	first, *others = value.split(";")
	attributes = {}
	for part in others:
		name, _equals, content = part.partition("=")
		attributes[name.strip().lower()] = content.strip()
	return clean(first.split("=", 1)[0], 60), attributes


def _kept(attributes):
	"""How long a browser keeps a cookie."""
	age = attributes.get("max-age", "")
	if age.lstrip("-").isdecimal() and len(age) < 12:
		seconds = int(age)
	elif attributes.get("expires"):
		try:
			date = parsedate_to_datetime(attributes["expires"].replace("-", " "))
			seconds = days_until(date if date.tzinfo else date.replace(tzinfo=datetime.UTC)) * 86400
		except (ValueError, TypeError, IndexError, OverflowError):
			return "until the browser closes"
	else:
		return "until the browser closes"
	return "deleted at once" if seconds <= 0 else f"kept {days(round(seconds / 86400))}" if seconds >= 86400 else "kept less than a day"


def _cookie_rows(answers):
	found = {}
	for answer in answers:
		for value in answer.all("Set-Cookie"):
			name, attributes = cookie(value)
			if name:
				found[name] = (attributes, answer.secure)
	if not found:
		return [row("Cookies", "none", GOOD, "", "", "set by the start page itself; scripts can set more")]
	rows = []
	for name, (attributes, secure) in list(found.items())[:MOST_COOKIES]:
		session = bool(SESSION.search(name)) and not CROSS_SITE.search(name)
		same, advice, rating = attributes.get("samesite", "").lower(), [], INFO
		if "secure" not in attributes and (secure or same == "none"):
			advice.append("Add Secure: it is then never sent without encryption.")
			rating = PROBLEM if same == "none" else IMPROVE
		if session and "httponly" not in attributes:
			advice.append("It looks like a login or session: add HttpOnly, so that scripts can't read it.")
			rating = rating if rating == PROBLEM else IMPROVE
		if session and not same:
			advice.append("Add SameSite=Lax or Strict.")
			rating = rating if rating == PROBLEM else IMPROVE
		parts = [label for key, label in (("secure", "Secure"), ("httponly", "HttpOnly")) if key in attributes] + ([f"SameSite={clean(same, 10).capitalize()}"] if same else [])
		parts.append(_kept(attributes))
		rows.append(row(f"Cookie {name}", ", ".join(parts), GOOD if rating == INFO and "secure" in attributes else rating, " ".join(advice)))
	if len(found) > MOST_COOKIES:
		rows.append(row("More cookies", len(found) - MOST_COOKIES, INFO))
	return rows


def _content_rows(answer, page):
	if not answer.secure:
		return []
	rows = []
	plain = [load for load in page.loads if join(answer.url, load.address).lower().startswith("http://")]
	active = [load.address for load in plain if load.kind in ("script", "style", "frame")]
	passive = [load.address for load in plain if load.kind in ("image", "media")]
	if active:
		rows.append(row("Unencrypted parts", listed((clean(a, 120) for a in active), 4), PROBLEM, "Browsers refuse to load these on an encrypted page. Change their addresses to https."))
	elif passive:
		rows.append(row("Unencrypted parts", listed((clean(a, 120) for a in passive), 4), IMPROVE, "Change the addresses of these images or media to https."))
	else:
		rows.append(row("Unencrypted parts", "none", GOOD))
	forms = [clean(f, 120) for f in page.forms if f.strip().lower().startswith("http://")]
	if forms:
		rows.append(row("Unencrypted forms", listed(forms, 4), PROBLEM, "What visitors enter is sent without encryption. Change the addresses to https."))
	return rows


def read_contact(answer):
	"""{"fields", "signed"} of a security.txt; None when the answer isn't one."""
	if answer.status != 200 or "html" in answer.header("Content-Type").lower():
		return None
	text = answer.body[:32768].decode("utf-8", "replace")
	fields = {}
	for line in text.splitlines()[:400]:
		found = re.match(r"([A-Za-z-]{3,30}):[ \t]*(\S.*)", line)
		if found:
			fields.setdefault(found.group(1).lower(), []).append(clean(found.group(2), 200))
	return {"fields": fields, "signed": "-----BEGIN PGP SIGNED MESSAGE-----" in text} if "contact" in fields or "expires" in fields else None


def fetch_contact(origin, budget, agent):
	answers, _problem = net.follow(f"{origin}/.well-known/security.txt", budget, agent)
	return read_contact(answers[-1])


def _contact_row(step):
	name = "Contact for security (security.txt)"
	found, why = settled(step)
	if found is None:
		return unknown(name, why) if why else row(name, "none", IMPROVE, "Publish /.well-known/security.txt: whoever finds a weakness then knows whom to tell.")
	fields = found["fields"]
	if "contact" not in fields:
		return row(name, "without a contact", IMPROVE, "The line Contact is missing. It is required.")
	value = listed(fields["contact"], 3)
	try:
		ends = datetime.datetime.fromisoformat(fields["expires"][0])
		ends = ends if ends.tzinfo else ends.replace(tzinfo=datetime.UTC)
	except (KeyError, ValueError):
		return row(name, value, IMPROVE, "The line Expires is missing or wrong. It is required, for example 2030-01-31T00:00:00Z.")
	if days_until(ends) < 0:
		return row(name, f"{value}; expired on {ends:%Y-%m-%d}", IMPROVE, "Check the contact and set a new date in the line Expires.")
	return row(name, f"{value}; valid until {ends:%Y-%m-%d}", GOOD, "", "", "signed; the signature was not checked" if found["signed"] else "")


def security_section(answers, page, readable, contact):
	last = answers[-1]
	if readable:
		own = [a for a in answers if a.host.removeprefix("www.") == last.host.removeprefix("www.")]
		rows = _policy_rows(last, page) + _header_rows(last) + _content_rows(last, page) + _cookie_rows(own)
	else:
		rows = [unknown("Headers and cookies", "the start page could not be read")]
	return section("security", "Security", rows + [_contact_row(contact)])
