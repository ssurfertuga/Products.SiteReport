"""Reaching other sites safely: addresses, connections, and a small HTTP client with limits.

Whoever uses the report decides which site this server connects to. So every connection, also after a redirect, goes
- only to http on port 80 or https on port 443,
- only to addresses on the public internet, and exactly to the address that was checked (no second name lookup),
- only within the time of the report's Budget and the size limits below.
"""

import http.client
import io
import ipaddress
import re
import socket
import ssl
import time
import zlib
from urllib.parse import quote
from urllib.parse import urljoin
from urllib.parse import urlsplit

from Products.SiteReport import agents

PORTS = {"http": 80, "https": 443}
MAX_REDIRECTS = 6
MAX_BODY = 1024 * 1024
CONNECT_SECONDS = 6
USER_AGENT = agents.neutral()
NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
LABEL = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)\Z")


class SiteError(ValueError):
	"""A site that can't be reached or checked. The message is shown to the user."""


class Refused(SiteError):
	"""An address that is never opened."""


def clean(text, limit=300):
	"""Text from outside as one printable line of limited length."""
	text = "".join(ch if ch.isprintable() else " " for ch in str(text)[:limit * 4])
	text = " ".join(text.split())
	return text if len(text) <= limit else text[:limit - 1] + "…"


DOT = re.compile(r"(?<=[^\W_])[.\u3002\uff0e\uff61](?=[^\W\d_][\w-])(?!(?:txt|xml)\b)")


def defuse(text):
	"""Text of a checked site so that mail programs and PDF viewers don't make its addresses clickable: example[.]com."""
	return DOT.sub("[.]", text.replace("://", "[:]//"))


class Dropped(SiteError):
	"""The server closed the connection before it answered. Busy servers do that now and then: worth asking once more."""


DROPPED = (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError, ssl.SSLZeroReturnError)


class Refusals:
	"""What the settings never allow: domains with the names below them, addresses and networks."""

	def __init__(self, entries=()):
		self.domains, self.networks = [], []
		for entry in entries:
			try:
				self.networks.append(ipaddress.ip_network(entry, strict=False))
			except ValueError:
				self.domains.append(entry)

	def check(self, host, addresses=()):
		if any(host == domain or host.endswith("." + domain) for domain in self.domains) or any(
			ipaddress.ip_address(address) in network for address in (*addresses, *filter(None, [as_address(host)])) for network in self.networks
		):
			raise Refused("this site is not checked here")

	def add_addresses(self, addresses):
		self.networks.extend(ipaddress.ip_network(address) for address in addresses)


class Budget:
	"""What one report may take and reach: its time, and what the settings refuse."""

	def __init__(self, seconds, refusals=None):
		self.end = time.monotonic() + seconds
		self.refusals = refusals or Refusals()

	def left(self, most=CONNECT_SECONDS):
		"""Seconds for the next step, at most the given number; SiteError when the time is used up."""
		seconds = self.end - time.monotonic()
		if seconds <= 0:
			raise SiteError("the time for this report is used up")
		return min(seconds, most)


def parse_host(text):
	"""The host name (ASCII form) of what someone typed: a name or any address of the site."""
	return parse_entry(text)[0]


def parse_entry(text):
	"""(host, link) of what someone typed. link: the whole address when it names more than the start page, else ''. It begins with // when no scheme was typed."""
	text = text.strip() if isinstance(text, str) else ""
	if as_address(text):
		return check_target(text), ""
	if not text or len(text) > 2000:
		raise SiteError("enter the address of a website, for example example.org")
	typed = bool(re.match(r"[a-z][a-z0-9+.-]*://", text, re.I))
	if not typed:
		text = "https://" + text
	try:
		parts = urlsplit(text)
		host, port = parts.hostname or "", parts.port
	except ValueError:
		raise SiteError("this is not a valid web address") from None
	if parts.scheme not in PORTS:
		raise Refused("only http and https addresses can be checked")
	if parts.username is not None or parts.password is not None:
		raise Refused("addresses with a user name or password are not checked")
	if port is not None and port != PORTS[parts.scheme]:
		raise Refused("only the usual ports, 80 and 443, are checked")
	more = parts.path not in ("", "/") or bool(parts.query)
	return check_target(host), (text if typed else text.removeprefix("https:")).split("#", 1)[0] if more else ""


def as_address(text):
	"""An IP address in its usual form, or '' when the text is something else. Of an IPv4 address inside an IPv6 one, the IPv4 address."""
	try:
		ip = ipaddress.ip_address(text.rstrip("."))
	except ValueError:
		return ""
	if ip.version == 6:
		if ip.scope_id:
			return ""
		ip = ip.ipv4_mapped or ip
	return str(ip)


def check_target(host):
	"""What may be opened: the name of a website or a public address."""
	address = as_address(host)
	if not address:
		return check_host(host)
	if not is_public(address):
		raise Refused("this address is not on the public internet")
	return address


def origin(scheme, host):
	return f"{scheme}://[{host}]" if ":" in host else f"{scheme}://{host}"


def check_host(host):
	host = host.rstrip(".").lower()
	try:
		ipaddress.ip_address(host.split("%", 1)[0])
	except ValueError:
		pass
	else:
		raise Refused("this is an IP address, not a name")
	if not host.isascii():
		try:
			host = host.encode("idna").decode("ascii").lower()
		except UnicodeError:
			raise SiteError("this is not a valid web address") from None
	labels = host.split(".")
	if len(host) > 253 or not all(LABEL.match(label) for label in labels):
		raise SiteError("this is not a valid web address")
	if len(labels) < 2 or not re.search("[a-z]", labels[-1]):
		raise Refused("enter the full name of the website, for example example.org")
	return host


def show_host(host):
	"""The host name as people write it, with the ASCII form when that differs."""
	if "xn--" not in host:
		return host
	try:
		return f"{host.encode('ascii').decode('idna')} ({host})"
	except UnicodeError:
		return host


def is_public(address):
	"""True for a unicast address on the public internet (also looks at IPv4 addresses inside IPv6 ones)."""
	ip = ipaddress.ip_address(address.split("%", 1)[0])
	if ip.version == 6:
		if ip.ipv4_mapped is not None:
			ip = ip.ipv4_mapped
		elif any(ip in network for network in NAT64):
			ip = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
		elif ip.sixtofour is not None or ip.teredo is not None or int(ip) >> 32 == 0 or ip.is_site_local:
			return False
	return ip.is_global and not ip.is_multicast and not ip.is_unspecified


def lookup(host):
	"""All addresses of a host, as the system finds them."""
	infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
	return list(dict.fromkeys(info[4][0] for info in infos))


def resolve(host):
	"""The addresses of a host. One that isn't public is enough to refuse the host."""
	try:
		addresses = [as_address(host)] if as_address(host) else lookup(host)
	except (OSError, UnicodeError):
		raise SiteError(f"the name {clean(host, 80)} was not found") from None
	if not addresses:
		raise SiteError(f"the name {clean(host, 80)} has no address")
	if not all(is_public(address) for address in addresses):
		raise Refused(f"{clean(host, 80)} is not on the public internet")
	return addresses


def dial(address, port, timeout):
	return socket.create_connection((address, port), timeout)


def connect(addresses, port, budget):
	"""(socket, address) for the first address that answers."""
	error = None
	for address in addresses[:4]:
		try:
			return dial(address, port, budget.left()), address
		except OSError as exc:
			error = exc
	raise SiteError(f"no connection on port {port}: {reason(error)}")


def reason(exc):
	"""Why a connection failed, in plain words."""
	if isinstance(exc, TimeoutError):
		return "no answer in time"
	if isinstance(exc, ConnectionRefusedError):
		return "refused"
	if isinstance(exc, DROPPED):
		return "closed by the server"
	if isinstance(exc, ssl.SSLError):
		return clean((exc.reason or "encryption error").replace("_", " ").lower(), 80)
	return clean(getattr(exc, "strerror", None) or exc, 80)


class _Reader(io.RawIOBase):
	"""Reads a socket, each time with no more than the time that is left: slow drips can't hold a thread."""

	def __init__(self, sock, budget):
		self._sock, self._budget = sock, budget

	def readable(self):
		return True

	def readinto(self, buffer):
		self._sock.settimeout(self._budget.left())
		return self._sock.recv_into(buffer)


class _Socket:
	"""What http.client needs of a socket, with the Budget applied."""

	def __init__(self, sock, budget):
		self._sock, self._budget = sock, budget

	def sendall(self, data):
		self._sock.settimeout(self._budget.left())
		self._sock.sendall(data)

	def makefile(self, mode, *args, **kwargs):
		return io.BufferedReader(_Reader(self._sock, self._budget))

	def close(self):
		"""http.client closes too early, before the body is read: get() closes the real socket."""


class Answer:
	"""One answer of a web server."""

	def __init__(self, url, address, response, body, milliseconds, encoding, size):
		self.url = url
		self.address = address
		self.status = response.status
		self.reason = clean(response.reason, 60)
		self.headers = [(clean(k, 80), clean(v, 2000)) for k, v in response.getheaders()[:100]]
		self.body = body
		self.milliseconds = milliseconds
		self.encoding = encoding
		self.size = size               # bytes of the body as they came over the net

	def all(self, name):
		return [v for k, v in self.headers if k.lower() == name.lower()]

	def header(self, name):
		return next(iter(self.all(name)), "")

	@property
	def host(self):
		return urlsplit(self.url).hostname

	@property
	def secure(self):
		return self.url.startswith("https://")


REFUSES = "the site refuses automatic checks"


def refuses(answer):
	"""Whether the server turns away this kind of visitor: too many requests, or the challenge of Cloudflare, which only a browser can pass."""
	return answer.status == 429 or answer.header("cf-mitigated").lower() == "challenge"


def unreadable(answer):
	"""Why an answer says nothing about the page or file that was asked for; '' when it does."""
	if refuses(answer) or answer.status == 403:
		return REFUSES
	if answer.status == 401:
		return "the site asks for a password"
	return f"the server answers with an error ({answer.status})" if answer.status >= 400 else ""


def fetch_file(url, budget, agent):
	"""The answer for a file that may be missing: None when the server says so (404, 410). SiteError when its answer tells nothing."""
	answers, problem = follow(url, budget, agent)
	if answers[-1].status in (404, 410):
		return None
	why = unreadable(answers[-1])
	if problem or why:
		raise SiteError(why or "a redirect could not be followed")
	return answers[-1]


def fetch_context():
	"""For reading pages: certificates are judged in tls.py, a wrong one must not prevent the rest of the report."""
	context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
	context.check_hostname = False
	context.verify_mode = ssl.CERT_NONE
	context.set_alpn_protocols(["http/1.1"])
	return context


def _read_body(response, encoding, most=MAX_BODY):
	data = response.read(most)
	size = len(data)
	if encoding in ("gzip", "x-gzip", "deflate"):
		unpack = zlib.decompressobj(47 if encoding != "deflate" else 15)
		try:
			data = unpack.decompress(data, most)
		except zlib.error:
			data = b""
	return data, size


def get(url, budget, agent=USER_AGENT, body=True, context=None, most=MAX_BODY, headers=()):
	"""One request, sent again once if the server drops it. The Answer, without following redirects. context: for a checked certificate."""
	try:
		return _get(url, budget, agent, body, context, most, headers)
	except Dropped:
		return _get(url, budget, agent, body, context, most, headers)


def _get(url, budget, agent, body, context, most, headers):
	parts = urlsplit(url)
	host = check_target(parts.hostname or "")
	if parts.hostname != host:          # written with other letters or a dot at the end: from here on there is only one way to write it
		url = f"{origin(parts.scheme, host)}{parts.path or '/'}" + (f"?{parts.query}" if parts.query else "")
	if parts.scheme not in PORTS:
		raise Refused("the address is neither http nor https")
	if parts.port not in (None, PORTS[parts.scheme]):
		raise Refused("the address uses another port than 80 or 443")
	started = time.monotonic()
	addresses = resolve(host)
	budget.refusals.check(host, addresses)
	sock, address = connect(addresses, PORTS[parts.scheme], budget)
	try:
		if parts.scheme == "https":
			sock.settimeout(budget.left())
			sock = (context or fetch_context()).wrap_socket(sock, server_hostname=host)
		conn = http.client.HTTPConnection(host, PORTS[parts.scheme])
		conn.default_port = PORTS[parts.scheme]          # else the Host header names port 443, which browsers never do
		conn.sock = _Socket(sock, budget)
		path = quote(parts.path or "/", safe="/%:=&~+!$,;'@()*") + (f"?{quote(parts.query, safe='/%:=&?~+!$,;@()*')}" if parts.query else "")
		conn.putrequest("GET", path, skip_accept_encoding=True)
		for name, value in (("User-Agent", agent), ("Accept", "text/html,*/*;q=0.5"), ("Accept-Encoding", "gzip"), ("Connection", "close"), *headers):
			conn.putheader(name, value)
		conn.endheaders()
		response = conn.getresponse()
		milliseconds = int((time.monotonic() - started) * 1000)
		encoding = clean(response.getheader("Content-Encoding") or "", 20).lower()
		content, size = b"", 0
		if body:
			try:
				content, size = _read_body(response, encoding, most)
			except http.client.IncompleteRead as exc:
				content = exc.partial[:most] if not encoding else b""
		return Answer(url, address, response, content, milliseconds, encoding, size)
	except SiteError:
		raise
	except (OSError, http.client.HTTPException, ValueError) as exc:
		kind = Dropped if isinstance(exc, DROPPED) else SiteError
		raise kind(f"the server's answer could not be read: {reason(exc)}") from None
	finally:
		sock.close()


def location(answer):
	"""The address a redirect names. Servers may send it in UTF-8, which http.client reads as Latin-1; browsers understand it."""
	target = answer.header("Location")
	try:
		return target.encode("latin-1").decode("utf-8")
	except UnicodeError:
		return target


def follow(url, budget, agent=USER_AGENT, context=None):
	"""([Answer], problem): the answers up to the final page. problem says why the last redirect was not followed."""
	answers = []
	while True:
		try:
			answer = get(url, budget, agent, context=context)
		except SiteError as exc:
			if not answers:
				raise
			return answers, f"the redirect to {clean(url, 200)} could not be followed: {exc}"
		answers.append(answer)
		target = location(answer)
		if answer.status not in (301, 302, 303, 307, 308) or not target:
			return answers, ""
		if len(answers) > MAX_REDIRECTS:
			return answers, "the site redirects too often"
		try:
			url = urljoin(url, target).split("#", 1)[0]
			urlsplit(url).port
		except ValueError:
			return answers, "the site redirects to an address that isn't valid"
