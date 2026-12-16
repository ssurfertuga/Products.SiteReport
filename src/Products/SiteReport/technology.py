"""What a page loads from others, what it is built with, and its size. The lists are our own, short ones: they name what is common."""

import re
from urllib.parse import urlsplit

from Products.SiteReport import net
from Products.SiteReport import servers
from Products.SiteReport.net import clean
from Products.SiteReport.page import join
from Products.SiteReport.rows import GOOD
from Products.SiteReport.rows import IMPROVE
from Products.SiteReport.rows import INFO
from Products.SiteReport.rows import listed
from Products.SiteReport.rows import row
from Products.SiteReport.rows import section
from Products.SiteReport.rows import unknown

ONLY_HTML = "only what the HTML shows; scripts can load more"
TRACKER, CONSENT, EMBED = "tracker", "consent", "embed"
# host, or the end of one, with an optional path -> (name, kind)
SERVICES = (
	("google-analytics.com", "Google Analytics", TRACKER), ("googletagmanager.com/gtag/js", "Google Analytics or Ads (gtag)", TRACKER), ("googletagmanager.com", "Google Tag Manager", TRACKER),
	("doubleclick.net", "Google advertising", TRACKER), ("googlesyndication.com", "Google AdSense", TRACKER), ("googleadservices.com", "Google Ads", TRACKER),
	("connect.facebook.net", "Meta Pixel", TRACKER), ("facebook.com/tr", "Meta Pixel", TRACKER), ("static.ads-twitter.com", "X Ads", TRACKER), ("analytics.tiktok.com", "TikTok Pixel", TRACKER),
	("snap.licdn.com", "LinkedIn Insight", TRACKER), ("px.ads.linkedin.com", "LinkedIn Insight", TRACKER), ("clarity.ms", "Microsoft Clarity", TRACKER), ("bat.bing.com", "Microsoft Advertising", TRACKER),
	("hotjar.com", "Hotjar", TRACKER), ("mc.yandex.ru", "Yandex Metrica", TRACKER), ("ct.pinterest.com", "Pinterest Tag", TRACKER), ("sc-static.net", "Snap Pixel", TRACKER),
	("cdn.segment.com", "Segment", TRACKER), ("mxpnl.com", "Mixpanel", TRACKER), ("mixpanel.com", "Mixpanel", TRACKER), ("amplitude.com", "Amplitude", TRACKER), ("fullstory.com", "FullStory", TRACKER),
	("js.hs-scripts.com", "HubSpot", TRACKER), ("hs-analytics.net", "HubSpot", TRACKER), ("criteo.com", "Criteo", TRACKER), ("criteo.net", "Criteo", TRACKER), ("taboola.com", "Taboola", TRACKER),
	("outbrain.com", "Outbrain", TRACKER), ("scorecardresearch.com", "Comscore", TRACKER), ("quantserve.com", "Quantcast", TRACKER), ("matomo.cloud", "Matomo", TRACKER),
	("static.cloudflareinsights.com", "Cloudflare Web Analytics", TRACKER), ("plausible.io", "Plausible", TRACKER), ("usefathom.com", "Fathom", TRACKER), ("stats.wp.com", "Jetpack statistics", TRACKER),
	("umami.is", "Umami", TRACKER), ("simpleanalyticscdn.com", "Simple Analytics", TRACKER), ("nr-data.net", "New Relic", TRACKER), ("js-agent.newrelic.com", "New Relic", TRACKER),
	("cookiebot.com", "Cookiebot", CONSENT), ("cookielaw.org", "OneTrust", CONSENT), ("onetrust.com", "OneTrust", CONSENT), ("usercentrics.eu", "Usercentrics", CONSENT), ("didomi.io", "Didomi", CONSENT),
	("iubenda.com", "iubenda", CONSENT), ("cookieyes.com", "CookieYes", CONSENT), ("trustarc.com", "TrustArc", CONSENT), ("consentmanager.net", "consentmanager", CONSENT), ("axept.io", "Axeptio", CONSENT),
	("youtube.com", "YouTube", EMBED), ("youtube-nocookie.com", "YouTube (without cookies)", EMBED), ("player.vimeo.com", "Vimeo", EMBED), ("maps.googleapis.com", "Google Maps", EMBED),
	("google.com/maps", "Google Maps", EMBED), ("google.com/recaptcha", "Google reCAPTCHA", EMBED), ("recaptcha.net", "Google reCAPTCHA", EMBED), ("gstatic.com/recaptcha", "Google reCAPTCHA", EMBED),
	("hcaptcha.com", "hCaptcha", EMBED), ("challenges.cloudflare.com", "Cloudflare Turnstile", EMBED), ("js.stripe.com", "Stripe", EMBED), ("paypal.com", "PayPal", EMBED), ("platform.twitter.com", "X widgets", EMBED),
	("instagram.com", "Instagram", EMBED), ("open.spotify.com", "Spotify", EMBED), ("w.soundcloud.com", "SoundCloud", EMBED), ("openstreetmap.org", "OpenStreetMap", EMBED), ("intercom.io", "Intercom", EMBED),
	("tawk.to", "tawk.to", EMBED), ("crisp.chat", "Crisp", EMBED), ("zdassets.com", "Zendesk", EMBED), ("disqus.com", "Disqus", EMBED), ("typekit.net", "Adobe Fonts", EMBED), ("use.fontawesome.com", "Font Awesome", EMBED),
	("kit.fontawesome.com", "Font Awesome", EMBED),
)
GOOGLE_FONTS = ("fonts.googleapis.com", "fonts.gstatic.com")
# typical calls in scripts inside the page -> (name, kind)
CALLS = (
	(r"\bgtag\s*\(\s*['\"]config", "Google Analytics or Ads (gtag)", TRACKER), (r"googletagmanager\.com/gtm\.js", "Google Tag Manager", TRACKER), (r"\bfbq\s*\(\s*['\"]init", "Meta Pixel", TRACKER),
	(r"\b_paq\.push", "Matomo", TRACKER), (r"\bttq\.load\s*\(", "TikTok Pixel", TRACKER), (r"_linkedin_partner_id", "LinkedIn Insight", TRACKER), (r"static\.hotjar\.com", "Hotjar", TRACKER),
	(r"clarity\.ms/tag", "Microsoft Clarity", TRACKER), (r"\bym\s*\(\s*\d+\s*,\s*['\"]init", "Yandex Metrica", TRACKER), (r"\bposthog\.init\s*\(", "PostHog", TRACKER),
)
# file names of libraries; the group is the version
LIBRARIES = (
	(r"jquery[.-]?(\d+(?:\.\d+)+)?(?:\.slim)?(?:\.min)?\.js|/jquery/(\d+(?:\.\d+)+)/|jquery@(\d+(?:\.\d+)+)", "jQuery"), (r"jquery-ui|/jqueryui/(\d+(?:\.\d+)+)", "jQuery UI"),
	(r"bootstrap(?:@|/|-)(\d+(?:\.\d+)+)|bootstrap(?:\.bundle)?(?:\.min)?\.(?:js|css)", "Bootstrap"), (r"/react(?:-dom)?(?:@(\d+(?:\.\d+)+)|[./-])", "React"),
	(r"/vue(?:@(\d+(?:\.\d+)+)|\.(?:global|min|runtime|esm)|\.js)", "Vue"), (r"angular(?:js)?/(\d+(?:\.\d+)+)|/angular(?:\.min)?\.js", "AngularJS"), (r"alpinejs(?:@(\d+(?:\.\d+)+))?", "Alpine.js"),
	(r"htmx(?:\.org)?(?:@(\d+(?:\.\d+)+)|(?:\.min)?\.js)", "htmx"), (r"font-?awesome", "Font Awesome"), (r"swiper(?:@(\d+)|-bundle|(?:\.min)?\.(?:js|css))", "Swiper"), (r"lodash(?:@(\d+(?:\.\d+)+)|(?:\.min)?\.js)", "Lodash"),
	(r"modernizr", "Modernizr"), (r"three(?:@(\d+(?:\.\d+)+)|(?:\.module)?(?:\.min)?\.js)", "three.js"), (r"gsap(?:@|/)?(\d+(?:\.\d+)+)?", "GSAP"), (r"moment(?:\.min)?\.js", "Moment.js"),
	(r"/elementor/", "Elementor"), (r"/woocommerce/", "WooCommerce"), (r"tailwind(?:css)?", "Tailwind CSS"),
)


def _size(number):
	return f"{number / 1024:.0f} KB" if number >= 10240 else f"{number / 1024:.1f} KB" if number >= 1024 else f"{number} bytes"


def foreign(answer, page, domain):
	"""[(load, host, complete address)] of what comes from another domain than the site's own."""
	own = answer.host.removeprefix("www.")
	if answer.host == domain or answer.host.endswith("." + domain):
		own = domain
	found = []
	for load in page.loads:
		address = join(answer.url, load.address)
		parts = urlsplit(address)
		host = (parts.hostname or "").rstrip(".")
		if parts.scheme in net.PORTS and host and host != own and not host.endswith("." + own):
			found.append((load, host, address))
	return found


def services(loaded, scripts):
	"""{kind: [names]} of the known services."""
	found = {}
	for _load, host, address in loaded:
		place = host + urlsplit(address).path
		for known, name, kind in SERVICES:
			end, slash, path = known.partition("/")
			if (host == end or host.endswith("." + end)) and (not slash or place[len(host):].startswith("/" + path)):
				found.setdefault(kind, {})[name] = True
				break
	text = "\n".join(scripts)
	for pattern, name, kind in CALLS:
		if re.search(pattern, text):
			found.setdefault(kind, {})[name] = True
	return {kind: list(names) for kind, names in found.items()}


def libraries(page):
	"""{name: version or ''}"""
	found = {}
	for load in page.loads:
		if load.kind in ("script", "style", "hint"):
			for pattern, name in LIBRARIES:
				match = re.search(pattern, load.address, re.I)
				if match:
					found[name] = found.get(name) or next((g for g in match.groups() if g), "")
	return found


def technology_section(answer, page, readable, domain, chain):
	name, title = "technology", "Privacy and technology"
	if not readable:
		return section(name, title, [unknown("Content of the page", "the start page could not be read")])
	loaded = foreign(answer, page, domain)
	hosts = list(dict.fromkeys(host for _load, host, _address in loaded))
	known = services(loaded, page.scripts)
	rows = [row("Loaded from other sites", listed((clean(net.show_host(h), 80) for h in hosts), 20) if hosts else "nothing", INFO if hosts else GOOD, "Each of these companies learns the visitor's address. Keep only what you need." if hosts else "", "", ONLY_HTML)]
	trackers = known.get(TRACKER, [])
	rows.append(row("Statistics and advertising", listed(trackers, 20) if trackers else "none found", IMPROVE if trackers else GOOD, "They are in the page before the visitor could agree to anything. Check whether the law where your visitors live allows that." if trackers else "", "", ONLY_HTML))
	if known.get(CONSENT):
		rows.append(row("Consent tool", listed(known[CONSENT]), INFO))
	if known.get(EMBED):
		rows.append(row("Embedded services", listed(known[EMBED], 20), INFO))
	if any(host in GOOGLE_FONTS for host in hosts):
		rows.append(row("Fonts", "from Google's servers", IMPROVE, "Keep the font files on your own server: faster, and Google doesn't learn who visits the site."))
	unchecked = [address for load, _host, address in loaded if load.kind == "script" and not load.checked]
	if unchecked:
		rows.append(row("Foreign scripts without a checksum", len(unchecked), INFO, "If a file never changes, add the attribute integrity: browsers then refuse a manipulated copy."))
	built = libraries(page)
	software = [f.label() for f in chain.ordered() if f.place == servers.SOFTWARE]
	shown = software + [f"{n} {v}".strip() for n, v in built.items() if n not in software]
	old = re.match(r"([12])\.|3\.[0-4]\.", built.get("jQuery", ""))
	rows.append(row("Built with", listed(shown, 20) if shown else "nothing recognised", IMPROVE if old else INFO, "This jQuery has known weaknesses. Update to the current version." if old else "", "", "judged by names of files and headers" if shown else ""))
	body = len(answer.body)
	whole = f"{_size(body)}{' or more' if body >= net.MAX_BODY else ''}"
	if answer.encoding:
		rows.append(row("Page size", f"{whole}, {_size(answer.size)} sent ({answer.encoding})", GOOD, "", "", "only the HTML"))
	else:
		rows.append(row("Page size", f"{whole}, not compressed", IMPROVE if body > 2048 else INFO, "Switch on compression in the web server: pages load faster." if body > 2048 else "", "", "only the HTML"))
	count = {kind: sum(load.kind == kind for load in page.loads) for kind in ("script", "style")}
	rows.append(row("Files named in the page", f"scripts: {count['script']}, style sheets: {count['style']}, images: {page.images}", INFO))
	if re.search(r'\bh3(-\d+)?=', answer.header("Alt-Svc")):
		rows.append(row("HTTP/3", "offered", GOOD))
	return section(name, title, rows)
