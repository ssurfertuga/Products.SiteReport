"""Security, search and sharing, privacy and technology: what is said about simulated pages."""

import gzip
import json
import unittest

import sites
from Products.SiteReport import page as pages
from Products.SiteReport import report
from Products.SiteReport import security
from Products.SiteReport import sharing
from Products.SiteReport import technology
from test_network import soon
from test_report import Base

HEAD = '<!doctype html><html lang="en"><title>T</title>'


def routes(files, page=HEAD, headers=(), status="200 OK"):
	"""A site: the start page, and files by path as (text, type)."""
	def reply(request):
		path = request.split(b" ")[1].decode()
		if path == "/":
			return sites.answer(page, status, headers)
		if path in files:
			body, kind = files[path]
			body = body if isinstance(body, bytes) else body.encode()
			return f"HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
		return sites.answer("<html>not here</html>", "404 Not Found")
	return reply


class Content(Base):
	def look(self, name, page=HEAD, headers=(), files=None, **options):
		return self.rows(self.check(routes(files or {}, page, headers), **options), name)

	def test_policy(self):
		name = "Allowed content (CSP)"
		for policy, rating in (
			("default-src 'self'", "good"), ("script-src 'none'; default-src *", "good"), ("default-src 'self' 'unsafe-inline'", "improve"), ("script-src 'self' 'unsafe-inline' 'nonce-abc'", "good"),
			("script-src https:", "improve"), ("script-src 'strict-dynamic' 'nonce-a' https: 'unsafe-inline'", "good"), ("img-src 'self'", "improve"), ("", "improve"), (";;;", "improve"),
		):
			with self.subTest(policy=policy):
				self.assertEqual(self.look("security", headers=[f"Content-Security-Policy: {policy}"])[name]["rating"], rating)
		self.assertEqual(self.look("security", HEAD + "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'\">")[name]["rating"], "good")
		self.assertIn("only watched", self.look("security", headers=["Content-Security-Policy-Report-Only: default-src 'self'"])[name]["value"])

	def test_headers(self):
		rows = self.look("security", headers=["X-Frame-Options: sameorigin", "X-Content-Type-Options: nosniff", "Referrer-Policy: no-referrer, strict-origin", "Permissions-Policy: camera=()", "X-XSS-Protection: 1"])
		self.assertEqual([rows[n]["rating"] for n in ("Shown inside other sites", "File types", "Address passed on to other sites", "Camera, microphone, location")], ["good"] * 4)
		self.assertEqual(rows["Outdated headers"]["value"], "X-XSS-Protection")
		rows = self.look("security", headers=["Content-Security-Policy: frame-ancestors *", "X-Frame-Options: DENY", "Referrer-Policy: unsafe-url"])
		self.assertEqual([rows[n]["rating"] for n in ("Shown inside other sites", "File types", "Address passed on to other sites")], ["improve"] * 3)          # frame-ancestors wins over the old header

	def test_cookies(self):
		rows = self.look("security", headers=[
			"Set-Cookie: sessionid=very-secret; Path=/", "Set-Cookie: good=very-secret; Secure; HttpOnly; SameSite=lax; Max-Age=864000", "Set-Cookie: bad=1; SameSite=None",
			"Set-Cookie: csrftoken=1; Secure; SameSite=Lax; Expires=Wed, 01-Jan-2020 00:00:00 GMT", "Set-Cookie: odd=1; Secure; Max-Age=x; Expires=never",
		])
		self.assertEqual({n: rows[f"Cookie {n}"]["rating"] for n in ("sessionid", "good", "bad", "csrftoken", "odd")}, {"sessionid": "improve", "good": "good", "bad": "problem", "csrftoken": "good", "odd": "good"})
		self.assertEqual([rows[f"Cookie {n}"]["value"] for n in ("good", "csrftoken", "odd")], ["Secure, HttpOnly, SameSite=Lax, kept 10 days", "Secure, SameSite=Lax, deleted at once", "Secure, until the browser closes"])
		self.assertIn("HttpOnly", rows["Cookie sessionid"]["advice"])
		self.assertNotIn("very-secret", json.dumps(rows))

	def test_unencrypted_parts(self):
		for tag, rating in (('<script src="http://a.example/x.js"></script>', "problem"), ('<img src="http://a.example/x.png" alt="">', "improve"), ('<img src="//a.example/x.png" alt=""><a href="http://b.example/">', "good")):
			self.assertEqual(self.look("security", HEAD + tag)["Unencrypted parts"]["rating"], rating, tag)
		self.assertEqual(self.look("security", HEAD + '<form action="http://a.example/send">')["Unencrypted forms"]["rating"], "problem")

	def test_security_txt(self):
		name, path = "Contact for security (security.txt)", "/.well-known/security.txt"
		for text, kind, rating, part in (
			(f"Contact: mailto:a@b.example\r\nExpires: {soon(90)}\r\n", "text/plain", "good", "valid until"), (f"Contact: mailto:a@b.example\nExpires: {soon(-9)}\n", "text/plain", "improve", "expired on"),
			("Contact: mailto:a@b.example\n", "text/plain", "improve", "a@b.example"), (f"Expires: {soon(9)}\n", "text/plain", "improve", "without a contact"),
			("<html>Contact: x", "text/html", "improve", "none"), ("hello", "text/plain", "improve", "none"), ("Contact: x\nExpires: tomorrow", "text/plain", "improve", "x"),
		):
			with self.subTest(text=text):
				row = self.look("security", files={path: (text, kind)})[name]
				self.assertEqual(row["rating"], rating)
				self.assertIn(part, row["value"])

	def test_search_files(self):
		sitemap = ("<?xml version='1.0'?><urlset xmlns='x'>" + "<url><loc>a</loc></url>" * 3 + "</urlset>", "text/xml")
		for files, robots, found in (
			({}, "none", "none"), ({"/sitemap.xml": sitemap}, "none", "pages: 3"), ({"/robots.txt": ("User-agent: *\nDisallow: /\n", "text/plain")}, "keeps all search engines out", "none"),
			({"/robots.txt": ("User-agent: bad\nUser-agent: worse\nDisallow: /\n\nUser-agent: *\nDisallow: /private\nSitemap: /map.xml", "text/plain"), "/map.xml": sitemap}, "present", "pages: 3"),
			({"/robots.txt": ("Sitemap: https://site.example/no.xml", "text/plain")}, "present", "named in robots.txt, but not usable"),
			({"/robots.txt": ("Sitemap: /map.xml.gz", "text/plain"), "/map.xml.gz": (gzip.compress(sitemap[0].encode()), "application/gzip")}, "present", "pages: 3"),
			({"/sitemap.xml": ("<sitemapindex><sitemap><loc>a</loc></sitemap></sitemapindex>", "text/xml")}, "none", "index of sitemaps: 1"),
		):
			with self.subTest(files=files):
				rows = self.look("sharing", files=files)
				self.assertEqual((rows["robots.txt"]["value"], rows["Sitemap"]["value"]), (robots, found))

	def test_other_hosts_are_never_asked_for_a_sitemap(self):
		asked = []

		def reply(request):
			asked.append(request.split(b"\r\n")[1])
			return routes({"/robots.txt": ("Sitemap: https://victim.example/search?q=1\nSitemap: http://[broken", "text/plain")})(request)

		row = self.rows(self.check(reply), "sharing")["Sitemap"]
		self.assertEqual((row["value"], row["source"]), ("https://victim.example/search?q=1", "on another host, not read"))
		self.assertEqual(set(asked), {b"Host: site.example"})

	def test_sharing(self):
		rows = self.look("sharing", HEAD + '''<link rel="canonical" href="/"><meta property="og:title" content="Nice"><meta property="og:type" content="website"><meta property="og:url" content="https://site.example/">
			<meta property="og:image" content="https://site.example/a.png"><meta name="twitter:card" content="summary_large_image"><meta name="viewport" content="width=device-width, initial-scale=1">
			<link rel="alternate" hreflang="en" href="https://site.example/"><link rel="alternate" hreflang="x-default" href="https://site.example/"><h1>One</h1><img src="a.png" alt="">
			<script type="application/ld+json">{"@context": "https://schema.org", "@graph": [{"@type": "Person"}, {"@type": ["Organization", "NGO"]}]}</script>''')
		good = ("Search engines", "Main address (canonical)", "Share preview (Open Graph)", "Share preview on X", "Structured data", "Languages (hreflang)", "Phones", "Main heading (h1)", "Images without description")
		self.assertEqual({n: rows[n]["rating"] for n in good}, dict.fromkeys(good, "good"))
		self.assertEqual((rows["Structured data"]["value"], rows["Main address (canonical)"]["value"]), ("Person, Organization, NGO", "https://site.example/"))

	def test_sharing_faults(self):
		rows = self.look("sharing", HEAD + '''<meta name="robots" content="NoIndex"><link rel=canonical href="https://other.example/"><meta property="og:title" content="x"><meta property="og:image" content="/a.png">
			<meta name="viewport" content="width=device-width, maximum-scale=1.0, user-scalable=no"><script type="application/ld+json">{broken</script><img src=a.png><link rel="alternate" hreflang="de" href="/de/">''')
		self.assertEqual({n: rows[n]["rating"] for n in ("Search engines", "Main address (canonical)", "Share preview (Open Graph)", "Share image", "Phones", "Structured data", "Images without description", "Languages (hreflang)", "Main heading (h1)")}, {
			"Search engines": "improve", "Main address (canonical)": "improve", "Share preview (Open Graph)": "improve", "Share image": "improve", "Phones": "improve", "Structured data": "problem",
			"Images without description": "improve", "Languages (hreflang)": "improve", "Main heading (h1)": "improve",
		})
		self.assertEqual(self.look("sharing", headers=["X-Robots-Tag: noindex"])["Search engines"]["rating"], "improve")

	def test_technology(self):
		rows = self.look("technology", HEAD + '''<script src="https://www.google-analytics.com/a.js"></script><script src="https://notgoogle-analytics.com/a.js" integrity="sha384-x"></script>
			<script type="text/plain" src="https://static.hotjar.com/h.js"></script><script>fbq('init', '1');</script><link rel="stylesheet" href="https://fonts.googleapis.com/css?family=A">
			<iframe src="https://www.youtube.com/embed/x"></iframe><script src="//cdn.site.example/jquery-3.4.1.min.js"></script><script src="https://consent.cookiebot.com/uc.js"></script><a href="https://friend.example/">''',
			headers=['Alt-Svc: h3=":443"; ma=86400'], records={"site.example SOA": ["ns.example. h.example. 1 2 3 4 5"]})
		self.assertEqual(rows["Loaded from other sites"]["value"], "www.google-analytics.com, notgoogle-analytics.com, fonts.googleapis.com, www.youtube.com, consent.cookiebot.com")
		self.assertEqual(rows["Statistics and advertising"]["value"], "Google Analytics, Meta Pixel")          # Hotjar waits for consent
		self.assertEqual([rows[n]["value"] for n in ("Consent tool", "Embedded services", "Fonts", "Foreign scripts without a checksum", "Built with", "HTTP/3")], ["Cookiebot", "YouTube", "from Google's servers", "2", "jQuery 3.4.1", "announced, but there was no answer to our question"])
		self.assertEqual(rows["Built with"]["rating"], "improve")

	def test_compression(self):
		self.assertEqual(self.look("technology", HEAD + "x" * 5000)["Page size"]["rating"], "improve")
		self.assertEqual(self.look("technology", HEAD)["Page size"]["rating"], "info")
		row = self.look("technology", gzip.compress((HEAD + "x" * 50000).encode()), headers=["Content-Encoding: gzip"])["Page size"]
		self.assertEqual(row["rating"], "good")
		self.assertIn("49 KB, ", row["value"])

	def test_error_pages_are_not_judged(self):
		result = self.check(routes({}, HEAD, status="403 Forbidden"))
		self.assertEqual(result["state"], report.DONE)
		for name, first in (("security", "Headers and cookies"), ("sharing", "Tags of the page"), ("technology", "Content of the page")):
			self.assertEqual(self.rows(result, name)[first]["value"], "could not be checked")

	def test_hostile_pages(self):
		nasty = (
			'<base href="http://[">' + '<script src="http://[x"></script><link rel=canonical href="http://[y"><img src="http://a:99999999/"><form action="http://[z">',
			'<script type="application/ld+json">' + "[" * 50000 + "</script>", '<script type="application/ld+json">[{"@type": {"a": 1}}, 5, null]</script>', "<script>" * 5000, "<script>" + "gtag ( " * 20000,
			'<meta property="og:title" content="\x00\x1b[31m">' + '<meta name="viewport">' * 500, '<link rel="alternate" hreflang="' + "x" * 9999 + '" href="' + "y" * 9999 + '">' * 300, "<img>" * 100000,
		)
		for body in nasty:
			with self.subTest(body=body[:60]):
				result = self.check(routes({}, HEAD + body))
				self.assertEqual((result["state"], len(result["sections"])), (report.DONE, 11))
				self.assertLess(result["seconds"], 5)
				self.assertLess(len(json.dumps(result)), 300000)


class Parts(unittest.TestCase):
	def test_directives(self):
		self.assertEqual(security.directives("Script-Src 'self';; script-src *; img-src"), {"script-src": ["'self'"], "img-src": []})

	def test_cookie(self):
		self.assertEqual(security.cookie("a=secret=1; Secure ; Path = /"), ("a", {"secure": "", "path": "/"}))
		self.assertEqual(security.cookie("")[0], "")

	def test_broken_addresses(self):
		for address in ("http://[", "http://a:b/", "http://a:999999/"):
			self.assertEqual(pages.join("https://site.example/", address), "")

	def test_deep_structured_data(self):
		self.assertEqual(sharing.structured(['{"@type": "A", "@graph": {"@type": "B", "@graph": [{"@type": "C"}]}}', "nope"]), (["A", "B", "C"], 1))

	def test_tables(self):
		self.assertEqual({kind for _host, _name, kind in technology.SERVICES}, {technology.TRACKER, technology.CONSENT, technology.EMBED})
