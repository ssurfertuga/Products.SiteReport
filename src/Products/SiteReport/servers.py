"""Which software answers, and what is behind it, judged only by a normal answer of the site.

Every finding says how sure it is: STATED (the server says so) or LIKELY (typical signs). Proxies can hide or change all of
it, so what isn't found is reported as hidden and never guessed.
"""

import re

from Products.SiteReport.net import clean

STATED, LIKELY, HIDDEN = "stated", "likely", "hidden"
EDGE, FRONT, APP, SOFTWARE, LANGUAGE, SYSTEM = range(6)       # the order of the chain, from the visitor inwards

# name in the Server or Via header (lower case) -> (shown name, place)
PRODUCTS = {
	"cloudflare": ("Cloudflare", EDGE), "cloudfront": ("Amazon CloudFront", EDGE), "akamaighost": ("Akamai", EDGE),
	"bunnycdn": ("bunny.net", EDGE), "sucuri": ("Sucuri", EDGE), "ddos-guard": ("DDoS-Guard", EDGE), "keycdn-engine": ("KeyCDN", EDGE),
	"vercel": ("Vercel", EDGE), "netlify": ("Netlify", EDGE), "github.com": ("GitHub", EDGE), "gws": ("Google", EDGE), "google": ("Google", EDGE),
	"awselb": ("AWS load balancer", EDGE), "vegur": ("Heroku", EDGE), "heroku": ("Heroku", EDGE),
	"nginx": ("nginx", FRONT), "openresty": ("OpenResty (nginx)", FRONT), "tengine": ("Tengine", FRONT), "apache": ("Apache", FRONT),
	"caddy": ("Caddy", FRONT), "litespeed": ("LiteSpeed", FRONT), "openlitespeed": ("OpenLiteSpeed", FRONT), "microsoft-iis": ("Microsoft IIS", FRONT),
	"lighttpd": ("lighttpd", FRONT), "envoy": ("Envoy", FRONT), "istio-envoy": ("Envoy (Istio)", FRONT), "traefik": ("Traefik", FRONT),
	"haproxy": ("HAProxy", FRONT), "varnish": ("Varnish", FRONT), "squid": ("Squid", FRONT), "h2o": ("H2O", FRONT), "angie": ("Angie", FRONT),
	"pingora": ("Pingora", FRONT), "kong": ("Kong", FRONT),
	"waitress": ("waitress", APP), "gunicorn": ("Gunicorn", APP), "uvicorn": ("Uvicorn", APP), "hypercorn": ("Hypercorn", APP), "daphne": ("Daphne", APP),
	"werkzeug": ("Werkzeug", APP), "cheroot": ("Cheroot", APP), "tornadoserver": ("Tornado", APP), "wsgiserver": ("WSGI server", APP),
	"uwsgi": ("uWSGI", APP), "granian": ("Granian", APP), "zserver": ("ZServer", APP), "kestrel": ("Kestrel", APP), "jetty": ("Jetty", APP),
	"apache-coyote": ("Apache Tomcat", APP), "tomcat": ("Apache Tomcat", APP), "puma": ("Puma", APP), "cowboy": ("Cowboy", APP),
	"unicorn": ("Unicorn", APP), "wildfly": ("WildFly", APP), "undertow": ("Undertow", APP),
	"phusion passenger": ("Phusion Passenger", APP), "passenger": ("Phusion Passenger", APP), "mod_wsgi": ("mod_wsgi", APP),
	"zope": ("Zope", SOFTWARE), "plone": ("Plone", SOFTWARE), "express": ("Express", SOFTWARE), "next.js": ("Next.js", SOFTWARE),
	"nuxt": ("Nuxt", SOFTWARE), "asp.net": ("ASP.NET", SOFTWARE), "servlet": ("Java Servlet", SOFTWARE), "jsp": ("JSP", SOFTWARE),
	"python": ("Python", LANGUAGE), "cpython": ("Python", LANGUAGE), "php": ("PHP", LANGUAGE), "perl": ("Perl", LANGUAGE), "mod_perl": ("Perl", LANGUAGE),
	"ruby": ("Ruby", LANGUAGE), "java": ("Java", LANGUAGE), "node.js": ("Node.js", LANGUAGE), "openssl": ("OpenSSL", SYSTEM),
}
# software named in the page or in X-Generator
GENERATORS = (
	"WordPress", "Drupal", "Joomla", "TYPO3", "Plone", "Zope", "Ghost", "Wix.com", "Squarespace", "Shopify", "MediaWiki", "Jekyll", "Hugo", "Gatsby",
	"Astro", "Docusaurus", "Sphinx", "Discourse", "PrestaShop", "Nextcloud", "Django", "Silva", "Contao", "concrete5", "Wagtail", "Webflow", "Eleventy",
)
# header that exists only with this software -> (name, place, certainty)
HEADERS = {
	"cf-ray": ("Cloudflare", EDGE, STATED), "x-amz-cf-id": ("Amazon CloudFront", EDGE, STATED), "x-vercel-id": ("Vercel", EDGE, STATED),
	"x-nf-request-id": ("Netlify", EDGE, STATED), "x-github-request-id": ("GitHub", EDGE, STATED), "x-sucuri-id": ("Sucuri", EDGE, STATED),
	"x-iinfo": ("Imperva", EDGE, LIKELY), "x-azure-ref": ("Azure Front Door", EDGE, STATED), "fly-request-id": ("Fly.io", EDGE, STATED),
	"x-akamai-transformed": ("Akamai", EDGE, STATED), "x-fastly-request-id": ("Fastly", EDGE, STATED),
	"x-varnish": ("Varnish", FRONT, STATED), "x-envoy-upstream-service-time": ("Envoy", FRONT, LIKELY), "x-kong-proxy-latency": ("Kong", FRONT, STATED),
	"x-litespeed-cache": ("LiteSpeed", FRONT, LIKELY), "x-aspnet-version": ("ASP.NET", SOFTWARE, STATED), "x-aspnetmvc-version": ("ASP.NET", SOFTWARE, STATED),
	"x-drupal-cache": ("Drupal", SOFTWARE, STATED), "x-drupal-dynamic-cache": ("Drupal", SOFTWARE, STATED), "x-shopid": ("Shopify", SOFTWARE, STATED),
	"x-wix-request-id": ("Wix", SOFTWARE, STATED), "x-magento-cache-debug": ("Magento", SOFTWARE, STATED), "x-nextjs-cache": ("Next.js", SOFTWARE, STATED),
	"x-pingback": ("WordPress", SOFTWARE, LIKELY), "x-discourse-route": ("Discourse", SOFTWARE, STATED),
}
COOKIES = (
	(r"__cf_bm|cf_clearance|__cflb", "Cloudflare", EDGE), (r"awsalb(cors|tg)?", "AWS load balancer", EDGE), (r"visid_incap_|incap_ses_", "Imperva", EDGE),
	(r"ak_bmsc|bm_sv", "Akamai", EDGE), (r"bigipserver", "F5 BIG-IP", FRONT),
	(r"phpsessid\Z", "PHP", LANGUAGE), (r"jsessionid\Z", "Java", LANGUAGE), (r"asp\.net_sessionid\Z|\.aspnetcore\.", "ASP.NET", SOFTWARE),
	(r"laravel_session\Z", "Laravel", SOFTWARE), (r"csrftoken\Z", "Django", SOFTWARE), (r"_zopeid\Z", "Zope", SOFTWARE),
	(r"connect\.sid\Z", "Express", SOFTWARE), (r"wordpress_|wp-settings", "WordPress", SOFTWARE), (r"_shopify_", "Shopify", SOFTWARE), (r"ci_session\Z", "CodeIgniter", SOFTWARE),
)
PATHS = (
	(r"/wp-(content|includes)/", "WordPress"), (r"/_next/static/", "Next.js"), (r"/_nuxt/", "Nuxt"), (r"/sites/(default|all)/(files|themes|modules)/", "Drupal"),
	(r"/media/(jui|system/js|vendor/joomla)", "Joomla"), (r"/typo3(conf|temp)/", "TYPO3"), (r"/\+\+(plone|theme)\+\+", "Plone"), (r"/\+\+resource\+\+", "Zope"),
	(r"//cdn\.shopify\.com/", "Shopify"), (r"//static\.parastorage\.com/", "Wix"), (r"/static/version\d+/frontend/", "Magento"), (r"/_astro/", "Astro"),
	(r"/_app/immutable/", "SvelteKit"),
)
# software -> what it always runs on
NEEDS = {
	"WordPress": "PHP", "Drupal": "PHP", "Joomla": "PHP", "TYPO3": "PHP", "MediaWiki": "PHP", "Magento": "PHP", "PrestaShop": "PHP", "Nextcloud": "PHP",
	"Laravel": "PHP", "CodeIgniter": "PHP", "Contao": "PHP", "concrete5": "PHP", "Plone": "Zope", "Silva": "Zope", "Zope": "Python", "Django": "Python", "Wagtail": "Django",
	"Werkzeug": "Python", "waitress": "Python", "Gunicorn": "Python", "Uvicorn": "Python", "Hypercorn": "Python", "Daphne": "Python", "Tornado": "Python",
	"Cheroot": "Python", "WSGI server": "Python", "mod_wsgi": "Python", "ZServer": "Zope", "Granian": "Python", "Express": "Node.js", "Ghost": "Node.js",
	"Apache Tomcat": "Java", "Jetty": "Java", "WildFly": "Java", "Undertow": "Java", "Java Servlet": "Java", "JSP": "Java", "Puma": "Ruby", "Unicorn": "Ruby",
	"Discourse": "Ruby", "ASP.NET": ".NET", "Kestrel": ".NET",
}
PLACE_OF = {name: place for name, place in PRODUCTS.values()}
TOKEN = re.compile(r"([A-Za-z][\w.+-]*(?: Passenger)?)(?:/([\w.+~-]+))?")
VERSION = re.compile(r"\d+(\.\d+)+")


class Finding:
	def __init__(self, name, place, certainty, source, version=""):
		self.name, self.place, self.certainty, self.source, self.version = name, place, certainty, source, version

	def label(self):
		return f"{self.name} {self.version}".strip()


class Chain:
	def __init__(self):
		self.found = {}

	def add(self, name, place, certainty, source, version=""):
		"""The surest source wins; a version is kept wherever it was found."""
		old = self.found.get(name)
		if old is None:
			self.found[name] = Finding(name, place, certainty, source, version)
		else:
			old.version = old.version or version
			if old.certainty != STATED and certainty == STATED:
				old.certainty, old.source = certainty, source

	def complete(self):
		for name in list(self.found):
			while name in NEEDS:
				needed = NEEDS[name]
				self.add(needed, PLACE_OF.get(needed, LANGUAGE if needed == ".NET" else SOFTWARE), LIKELY, f"{name} runs on it")
				name = needed

	def ordered(self):
		return sorted(self.found.values(), key=lambda f: f.place)


def _tokens(value):
	"""(name, version, comment) of each product in a Server, Via or X-Powered-By header."""
	for part in re.finditer(r"([^()]*)(?:\(([^()]*)\))?", value[:400]):
		words = list(TOKEN.finditer(part.group(1)))
		for word in words:
			yield word.group(1), word.group(2) or "", (part.group(2) or "") if word is words[-1] else ""


def _known(name):
	name = name.lower()
	return PRODUCTS.get(name) or PRODUCTS.get(name.split("-")[0] if name.startswith(("varnish", "tomcat")) else "")


def analyse(answer, page):
	"""The Chain of one Answer and its Page."""
	chain = Chain()
	for header in ("Server", "Via", "X-Powered-By"):
		for value in answer.all(header):
			for name, version, comment in _tokens(value):
				known = _known(name)
				source = f"{header}: {clean(value, 100)}"
				if known:
					chain.add(*known, STATED, source, clean(version, 30) if VERSION.search(version) else "")
				elif header == "Server" and not chain.found and re.search("[a-z]{3}", name, re.I):
					chain.add(clean(name, 40), FRONT, STATED, source, clean(version, 30))
				if header == "Server" and comment and re.fullmatch(r"[A-Za-z][\w .-]{2,30}", comment) and (known or ("",))[0] in ("Apache", "nginx"):
					chain.add(clean(comment, 30), SYSTEM, STATED, source)
	for name, (shown, place, certainty) in HEADERS.items():
		if answer.header(name):
			chain.add(shown, place, certainty, f"header {name}")
	if any(v.lower().startswith("cache-") for v in answer.all("X-Served-By")) and answer.header("X-Timer"):
		chain.add("Fastly", EDGE, LIKELY, "headers x-served-by and x-timer")
	for cookie in answer.all("Set-Cookie"):
		cookie = cookie.split("=", 1)[0].strip()
		for pattern, name, place in COOKIES:
			if re.match(pattern, cookie, re.I):
				chain.add(name, place, LIKELY, f"cookie {clean(cookie, 40)}")
	for source, value in (("X-Generator", answer.header("X-Generator")), ("generator tag", page.generator)):
		for name in GENERATORS:
			if re.match(re.escape(name) + r"\b", value, re.I):
				version = VERSION.search(value)
				chain.add(name.replace(".com", ""), SOFTWARE, STATED, f"{source}: {clean(value, 100)}", version.group(0)[:30] if version else "")
	links = "\n".join(page.links)
	for pattern, name in PATHS:
		found = re.search(pattern, links)
		if found:
			chain.add(name, SOFTWARE, LIKELY, f"path {clean(found.group(0), 60)} in the page")
	chain.complete()
	return chain
