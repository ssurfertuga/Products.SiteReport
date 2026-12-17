"""What search engines, social networks and readers with special needs find."""

import json
import re
import zlib
from urllib.parse import urlsplit

from Products.SiteReport import net
from Products.SiteReport.net import clean
from Products.SiteReport.page import join
from Products.SiteReport.rows import GOOD
from Products.SiteReport.rows import IMPROVE
from Products.SiteReport.rows import INFO
from Products.SiteReport.rows import PROBLEM
from Products.SiteReport.rows import listed
from Products.SiteReport.rows import row
from Products.SiteReport.rows import section
from Products.SiteReport.rows import settled
from Products.SiteReport.rows import unknown


def read_robots(answer):
	"""{"closed", "sitemaps"} of a robots.txt, None when there is none. closed: all search engines are kept out of the whole site."""
	if answer.status != 200 or "html" in answer.header("Content-Type").lower():
		return None
	agents, rules, starting, sitemaps = [], [], False, []
	for line in answer.body[:512 * 1024].decode("utf-8", "replace").splitlines()[:5000]:
		name, colon, value = line.split("#", 1)[0].partition(":")
		name, value = name.strip().lower().lstrip("﻿"), value.strip()
		if not colon:
			continue
		if name == "user-agent":
			agents = agents + [value] if starting else [value]
			starting = True
		elif name in ("allow", "disallow"):
			starting = False
			if "*" in agents and value:
				rules.append((name, value))
		elif name == "sitemap" and len(sitemaps) < 20:
			sitemaps.append(value[:500])
	closed = ("disallow", "/") in rules and not any(name == "allow" for name, _value in rules)
	return {"closed": closed, "sitemaps": sitemaps}


def read_sitemap(answer):
	"""(kind, entries) of a sitemap: kind is urlset or sitemapindex; None when the answer isn't one."""
	body = answer.body
	if body.startswith(b"\x1f\x8b"):
		try:
			body = zlib.decompressobj(47).decompress(body, net.MAX_BODY)
		except zlib.error:
			return None
	found = re.search(rb"<(?:\w{1,20}:)?(urlset|sitemapindex)[\s>]", body[:5000])
	if answer.status != 200 or not found:
		return None
	return found.group(1).decode(), len(re.findall(rb"<(?:\w{1,20}:)?loc[\s>]", body))


def fetch_files(origin, budget, agent):
	"""{"robots", "unread", "sitemap", "address", "problem"}: unread and problem say why a file could not be read. Of the sitemaps, the first one on the same host is read."""
	robots, unread = None, ""
	try:
		answer = net.fetch_file(f"{origin}/robots.txt", budget, agent)
		robots = read_robots(answer) if answer is not None else None
	except net.SiteError as exc:
		unread = str(exc)
	named = [join(origin + "/", s) for s in (robots or {}).get("sitemaps", [])]
	host = urlsplit(origin).hostname
	address = next((s for s in named if _host(s) == host), "" if named else f"{origin}/sitemap.xml")
	result = {"robots": robots, "unread": unread, "sitemap": None, "named": named, "address": address, "problem": ""}
	if address:
		try:
			answer = net.fetch_file(address, budget, agent)
			result["sitemap"] = read_sitemap(answer) if answer is not None else None
		except net.SiteError as exc:
			result["problem"] = str(exc)
	return result


def _host(address):
	try:
		return urlsplit(address).hostname
	except ValueError:
		return None


def _file_rows(step):
	found, why = settled(step)
	if found is None:
		return [unknown("robots.txt", why), unknown("Sitemap", why)]
	robots, sitemap = found["robots"], found["sitemap"]
	if found["unread"]:
		rows = [unknown("robots.txt", found["unread"])]
	elif robots is None:
		rows = [row("robots.txt", "none", INFO, "", "", "search engines may then read everything")]
	elif robots["closed"]:
		rows = [row("robots.txt", "keeps all search engines out", IMPROVE, "If the site should be found, remove the line Disallow: /")]
	else:
		rows = [row("robots.txt", "present", GOOD)]
	if sitemap:
		kind, entries = sitemap
		cut = " or more" if entries >= 5000 else ""
		rows.append(row("Sitemap", f"{'pages' if kind == 'urlset' else 'index of sitemaps'}: {entries}{cut}", GOOD if entries else IMPROVE, "" if entries else "It is empty.", "", clean(found["address"], 200)))
	elif found["problem"]:
		rows.append(unknown("Sitemap", found["problem"]))
	elif found["named"] and not found["address"]:
		rows.append(row("Sitemap", clean(found["named"][0], 200), INFO, "", "", "on another host, not read"))
	elif found["named"]:
		rows.append(row("Sitemap", "named in robots.txt, but not usable", PROBLEM, "Correct the address in robots.txt or the file itself.", "", clean(found["address"], 200)))
	else:
		rows.append(row("Sitemap", "none", IMPROVE, "Publish sitemap.xml and name it in robots.txt: search engines find new pages sooner."))
	return rows


def structured(data):
	"""(types, number of broken blocks) of the JSON-LD in a page."""
	types, broken = [], 0

	def look(item, depth):
		if depth > 3 or len(types) > 50:
			return
		if isinstance(item, list):
			for part in item[:50]:
				look(part, depth + 1)
		elif isinstance(item, dict):
			kinds = item.get("@type")
			types.extend(clean(k, 60) for k in (kinds if isinstance(kinds, list) else [kinds]) if isinstance(k, str))
			look(item.get("@graph"), depth + 1)

	for text in data:
		try:
			look(json.loads(text), 0)
		except (ValueError, RecursionError):
			broken += 1
	return list(dict.fromkeys(types)), broken


def _share_rows(page):
	meta, rows = page.meta, []
	needed = ("og:title", "og:type", "og:image", "og:url")
	missing = [n for n in needed if not meta.get(n, "").strip()]
	if len(missing) == len(needed):
		rows.append(row("Share preview (Open Graph)", "not set", IMPROVE, "Add the Open Graph tags: without them, social networks and messengers choose title and image themselves."))
	elif missing:
		rows.append(row("Share preview (Open Graph)", f"incomplete: {', '.join(missing)} missing", IMPROVE, "Add the missing tags."))
	else:
		rows.append(row("Share preview (Open Graph)", clean(meta["og:title"], 200), GOOD))
	image = clean(meta.get("og:image", ""), 300)
	if image:
		right = image.lower().startswith("https://")
		rows.append(row("Share image", image, INFO if right else IMPROVE, "" if right else "Give the complete address, with https://. Many networks don't show the image otherwise."))
	card = clean(meta.get("twitter:card", ""), 40)
	rows.append(row("Share preview on X", card or "not set", GOOD if card else INFO, "" if card else "Optional: the tag twitter:card with summary_large_image shows a large image."))
	return rows


def _language_row(page):
	languages = list(dict.fromkeys(code for code, _address in page.languages))
	if not languages:
		return row("Languages (hreflang)", "none announced", INFO)
	relative = [a for _code, a in page.languages if not a.lower().startswith(("http://", "https://"))]
	if relative:
		return row("Languages (hreflang)", listed(languages, 30), IMPROVE, "The addresses in the hreflang tags must be complete, with https://.")
	if "x-default" not in languages:
		return row("Languages (hreflang)", listed(languages, 30), INFO, "Optional: x-default names the page for all other languages.")
	return row("Languages (hreflang)", listed((c for c in languages if c != "x-default"), 30), GOOD)


def sharing_section(answer, page, unread, files):
	name, title = "sharing", "Search and sharing"
	if unread:
		return section(name, title, [unknown("Tags of the page", unread), *_file_rows(files)])
	base, rows = answer.url, []
	orders = ",".join([page.meta.get("robots", ""), page.meta.get("googlebot", ""), *(v for v in answer.all("X-Robots-Tag"))]).lower()
	hidden = re.search(r"\b(noindex|none)\b", orders)
	rows.append(row("Search engines", "told not to show this page" if hidden else "may show this page", IMPROVE if hidden else GOOD, "If the site should be found, remove noindex from the robots tag or the header X-Robots-Tag." if hidden else ""))
	if page.canonical:
		target = join(base, page.canonical)
		other = _host(target) != answer.host
		rows.append(row("Main address (canonical)", clean(target, 200), IMPROVE if other else GOOD, "It names another site: search engines then show that one instead of this one." if other else ""))
	else:
		rows.append(row("Main address (canonical)", "not set", IMPROVE, "Add a canonical link: search engines then know which of several addresses of a page to show."))
	rows += _file_rows(files) + _share_rows(page)
	types, broken = structured(page.data)
	types += [t for t in dict.fromkeys(clean(i.rstrip("/").rsplit("/", 1)[-1], 60) for i in page.items) if t not in types]
	if broken:
		rows.append(row("Structured data", listed(types) or "broken", PROBLEM, "A block of JSON-LD can't be read: search engines ignore it. Correct its JSON."))
	else:
		rows.append(row("Structured data", listed(types) or "none", GOOD if types else INFO, "" if types else "Optional: structured data (schema.org) tells search engines what the site is about."))
	rows.append(_language_row(page))
	view = page.meta.get("viewport", "").lower().replace(" ", "")
	if not view:
		rows.append(row("Phones", "no viewport tag", IMPROVE, "Add the viewport tag: without it, phones show the page as on a large screen, only smaller."))
	elif re.search(r"user-scalable=(no|0)|maximum-scale=1(\.0*)?(,|$)", view):
		rows.append(row("Phones", "visitors can't enlarge the page", IMPROVE, "Remove user-scalable=no and maximum-scale from the viewport tag: many people need to zoom."))
	else:
		rows.append(row("Phones", "prepared (viewport tag)", GOOD))
	rows.append(row("Main heading (h1)", page.headings or "none", GOOD if page.headings == 1 else INFO if page.headings else IMPROVE, "" if page.headings else "Give the page one main heading: it helps screen readers and search engines."))
	if page.images:
		rows.append(row("Images without description", f"{page.undescribed} of {page.images}", IMPROVE if page.undescribed else GOOD, "Add the attribute alt to each image, empty for mere decoration: screen readers need it." if page.undescribed else ""))
	return section(name, title, rows)
