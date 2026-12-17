"""What a page says about itself: title, description, language, generator, what it loads, and its tags for search engines and social networks."""

import re
from html.parser import HTMLParser
from urllib.parse import urljoin
from urllib.parse import urlsplit

from Products.SiteReport.net import clean

MAX_TEXT = 512 * 1024          # characters that are read; keeps the work for huge or hostile pages small
MAX_LINKS = 400
MAX_SCRIPT = 50000
CHARSETS = re.compile(r"(utf-?8|utf-?16(le|be)?|us-ascii|ascii|iso-?8859-\d+|latin-?1|windows-\d+|cp\d+|koi8-[ru]|shift_jis|euc-(jp|kr)|gb\w+|big5)\Z", re.I)


def join(base, address):
	"""The complete address of a link; '' for a broken one."""
	try:
		joined = urljoin(base, address.strip())
		urlsplit(joined).port
	except ValueError:
		return ""
	return joined


class Load:
	"""Something the page loads: kind is script, style, image, frame, media or hint (a connection or file announced early)."""

	def __init__(self, kind, address, checked=False):
		self.kind, self.address, self.checked = kind, address, checked


class _Parser(HTMLParser):
	SOURCES = {"script": "script", "img": "image", "iframe": "frame", "frame": "frame", "embed": "frame", "video": "media", "audio": "media", "source": "media", "track": "media"}

	def __init__(self):
		super().__init__(convert_charrefs=True)
		self.title, self.lang, self.meta, self.links, self.canonical = None, "", {}, [], ""
		self.loads, self.scripts, self.data, self.policies, self.languages, self.forms, self.items = [], [], [], [], [], [], []
		self.headings = self.images = self.undescribed = 0
		self.secrets = []          # where the forms send that ask for a password or a card number
		self.refresh = ""          # the address a meta tag sends visitors to
		self._in_title = False
		self._form = ""
		self._script = None        # the list that takes the text of the current script
		self._skip = 0             # inside svg: its title isn't the page's

	def handle_starttag(self, tag, attrs):
		attrs = {k: v or "" for k, v in attrs}
		if tag == "svg":
			self._skip += 1
		elif tag == "title" and self.title is None and not self._skip:
			self._in_title, self.title = True, ""
		elif tag == "html":
			self.lang = attrs.get("lang", "")
		elif tag == "meta":
			self._meta(attrs)
		elif tag == "link":
			self._link(attrs)
		elif tag == "h1":
			self.headings += 1
		elif tag == "img":
			self.images += 1
			self.undescribed += "alt" not in attrs
		elif tag == "form":
			self._form = attrs.get("action", "")[:500]
			if len(self.forms) < 50:
				self.forms.append(self._form)
		elif tag == "input" and len(self.secrets) < 50 and (attrs.get("type", "").lower() == "password" or attrs.get("autocomplete", "").lower().startswith("cc-")):
			self.secrets.append(self._form)
		kind = attrs.get("type", "").lower().split(";")[0].strip()
		if tag == "script" and kind == "application/ld+json":
			self._script = self.data
		elif tag == "script" and not attrs.get("src") and kind in ("", "module", "text/javascript", "application/javascript"):
			self._script = self.scripts
		if self._script is not None and tag == "script" and len(self._script) < 60:
			self._script.append("")
		if attrs.get("itemtype") and len(self.items) < 50:
			self.items.append(attrs["itemtype"][:200])
		blocked = tag == "script" and kind not in ("", "module", "text/javascript", "application/javascript")          # waits for consent, or is no script
		if tag in self.SOURCES and attrs.get("src") and not blocked:
			self._load(self.SOURCES[tag], attrs["src"], bool(attrs.get("integrity")))
		address = attrs.get("src") or (attrs.get("href") if tag in ("link", "a") else "")
		if address and len(self.links) < MAX_LINKS:
			self.links.append(address[:500])

	def _load(self, kind, address, checked=False):
		if len(self.loads) < MAX_LINKS and not address.lower().startswith(("data:", "blob:", "about:", "javascript:")):
			self.loads.append(Load(kind, address.strip()[:500], checked))

	def _meta(self, attrs):
		name = (attrs.get("name") or attrs.get("property") or "").lower()
		if name and name not in self.meta and len(self.meta) < 100:
			self.meta[name] = attrs.get("content", "")
		if attrs.get("http-equiv", "").lower() == "content-security-policy" and len(self.policies) < 5:
			self.policies.append(attrs.get("content", "")[:4000])
		if attrs.get("http-equiv", "").lower() == "refresh":
			found = re.search(r"url\s*=\s*[\"']?([^\"'\s]{1,2000})", attrs.get("content", "")[:3000], re.I)
			self.refresh = self.refresh or (found.group(1) if found else "")

	def _link(self, attrs):
		kinds, address = attrs.get("rel", "").lower().split(), attrs.get("href", "")
		if "canonical" in kinds:
			self.canonical = self.canonical or address
		if "alternate" in kinds and attrs.get("hreflang") and len(self.languages) < 200:
			self.languages.append((attrs["hreflang"].lower()[:20], address[:500]))
		if "stylesheet" in kinds:
			self._load("style", address, bool(attrs.get("integrity")))
		elif {"preload", "modulepreload", "preconnect", "dns-prefetch", "icon", "apple-touch-icon", "manifest"} & set(kinds) and address:
			self._load("image" if "icon" in kinds else "hint", address)

	def handle_endtag(self, tag):
		if tag == "title":
			self._in_title = False
		elif tag == "script":
			self._script = None
		elif tag == "form":
			self._form = ""
		elif tag == "svg" and self._skip:
			self._skip -= 1

	def handle_data(self, data):
		if self._in_title and len(self.title) < 1000:
			self.title += data
		elif self._script and len(self._script[-1]) < MAX_SCRIPT:
			self._script[-1] += data[:MAX_SCRIPT]


class Page:
	"""What was found. html: whether it was a page at all."""

	def __init__(self, title="", description="", lang="", generator="", canonical="", links=(), charset="", html=False, parser=None):
		self.title, self.description, self.lang = title, description, lang
		self.generator, self.canonical, self.links, self.charset = generator, canonical, list(links), charset
		self.html = html
		found = parser or _Parser()
		self.meta, self.loads, self.scripts, self.data, self.policies = found.meta, found.loads, found.scripts, found.data, found.policies
		self.languages, self.forms, self.items = found.languages, found.forms, found.items
		self.secrets, self.refresh = found.secrets, found.refresh
		self.headings, self.images, self.undescribed = found.headings, found.images, found.undescribed


def charset_of(answer):
	found = re.search(r"charset\s*=\s*[\"']?([\w-]+)", answer.header("Content-Type"), re.I)
	if not found:
		found = re.search(rb"<meta[^>]{0,200}charset\s*=\s*[\"']?([\w-]+)", answer.body[:4096], re.I)
	name = found.group(1) if found else ""
	name = name.decode("ascii", "replace") if isinstance(name, bytes) else name
	return name if CHARSETS.match(name) else ""


def read(answer):
	"""The Page of an Answer; an empty one when it isn't HTML."""
	kind = answer.header("Content-Type").lower()
	if "html" not in kind and not answer.body[:500].lstrip().lower().startswith((b"<!doctype html", b"<html")):
		return Page()
	charset = charset_of(answer)
	try:
		text = answer.body.decode(charset or "utf-8", "replace")
	except LookupError:
		text = answer.body.decode("utf-8", "replace")
	parser = _Parser()
	try:
		parser.feed(text[:MAX_TEXT])
	except (AssertionError, ValueError):
		pass                       # a page broken in a way the parser gives up on: what was found so far counts
	return Page(
		title=clean(parser.title or ""), description=clean(parser.meta.get("description", ""), 500),
		lang=clean(parser.lang, 20), generator=clean(parser.meta.get("generator", ""), 120),
		canonical=clean(parser.canonical), links=parser.links, charset=charset, html=True, parser=parser,
	)
