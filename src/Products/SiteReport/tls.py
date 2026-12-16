"""The encryption of a site: certificate, chain, trust, and the TLS versions it accepts."""

import datetime
import hashlib
import ssl
import warnings

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import ed448
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtensionOID
from cryptography.x509.oid import NameOID

from Products.SiteReport import net
from Products.SiteReport.net import clean

VERSIONS = (("TLS 1.3", ssl.TLSVersion.TLSv1_3), ("TLS 1.2", ssl.TLSVersion.TLSv1_2), ("TLS 1.1", ssl.TLSVersion.TLSv1_1), ("TLS 1.0", ssl.TLSVersion.TLSv1))
YES, NO, UNKNOWN = "yes", "no", "unknown"
POLICIES = {"2.23.140.1.2.1": "domain", "2.23.140.1.2.2": "organisation", "2.23.140.1.2.3": "person", "2.23.140.1.1": "extended"}
TRUST = {
	10: "the certificate has expired", 9: "the certificate is not valid yet", 18: "the certificate is signed by the site itself, not by a recognised issuer",
	19: "the chain ends in an issuer that isn't recognised", 20: "the issuer isn't recognised, or the server doesn't send the intermediate certificate",
	21: "the issuer isn't recognised, or the server doesn't send the intermediate certificate", 62: "the certificate is for another name", 64: "the certificate is for a name, not for this address",
}
WRONG_ADDRESS = 64


def trust_context():
	"""What a browser demands: a recognised issuer and the right name."""
	context = ssl.create_default_context()
	context.verify_flags &= ~ssl.VERIFY_X509_STRICT        # browsers accept the small deviations it refuses
	paths = ssl.get_default_verify_paths()
	if not (paths.cafile or paths.capath):
		try:
			import certifi
			context.load_verify_locations(certifi.where())
		except ImportError:
			pass
	return context


def has_trust_store():
	paths = ssl.get_default_verify_paths()
	if paths.cafile or paths.capath:
		return True
	try:
		import certifi  # noqa: F401
	except ImportError:
		return False
	return True


class Certificate:
	"""What one certificate says. Fields that can't be read stay empty."""

	def __init__(self, der):
		self.fingerprint = ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())
		with warnings.catch_warnings():
			warnings.simplefilter("ignore")
			cert = x509.load_der_x509_certificate(der)
			self.subject, self.issuer = self._name(cert, "subject"), self._name(cert, "issuer")
			self.self_signed = self._try(lambda: cert.subject == cert.issuer, False)
			self.starts, self.ends = cert.not_valid_before_utc, cert.not_valid_after_utc
			self.serial = self._try(lambda: f"{cert.serial_number:X}", "")
			self.names = self._try(lambda: [clean(n, 260) for n in self._extension(cert, ExtensionOID.SUBJECT_ALTERNATIVE_NAME).get_values_for_type(x509.DNSName)], [])
			self.signature = self._try(lambda: cert.signature_hash_algorithm.name.upper() if cert.signature_hash_algorithm else "built into the key type", "")
			self.transparency = self._try(lambda: len(list(self._extension(cert, ExtensionOID.PRECERT_SIGNED_CERTIFICATE_TIMESTAMPS))), 0)
			policies = self._try(lambda: [p.policy_identifier.dotted_string for p in self._extension(cert, ExtensionOID.CERTIFICATE_POLICIES)], [])
			self.validation = next((POLICIES[p] for p in policies if p in POLICIES), "")
			self.key, self.key_kind, self.key_bits = self._try(lambda: self._key(cert.public_key()), ("", "", 0))

	@staticmethod
	def _try(read, otherwise):
		try:
			return read()
		except Exception:          # certificates come from outside and break the rules in every way: no field may stop the report
			return otherwise

	@staticmethod
	def _extension(cert, oid):
		return cert.extensions.get_extension_for_oid(oid).value

	def _name(self, cert, which):
		def read():
			name = getattr(cert, which)
			parts = [name.get_attributes_for_oid(oid) for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME)]
			return clean(", ".join(str(p[0].value) for p in parts if p), 160)
		return self._try(read, "")

	@staticmethod
	def _key(key):
		if isinstance(key, rsa.RSAPublicKey):
			return f"RSA, {key.key_size} bits", "RSA", key.key_size
		if isinstance(key, ec.EllipticCurvePublicKey):
			return f"elliptic curve {clean(key.curve.name, 30)}, {key.curve.key_size} bits", "EC", key.curve.key_size
		if isinstance(key, ed25519.Ed25519PublicKey):
			return "Ed25519, 256 bits", "EC", 256
		if isinstance(key, ed448.Ed448PublicKey):
			return "Ed448, 456 bits", "EC", 456
		if isinstance(key, dsa.DSAPublicKey):
			return f"DSA, {key.key_size} bits", "DSA", key.key_size
		return "another type", "", 0

	def days_left(self, now=None):
		return (self.ends - (now or datetime.datetime.now(datetime.UTC))).total_seconds() / 86400

	def lifetime(self):
		return (self.ends - self.starts).total_seconds() / 86400


class Encryption:
	"""What was found. chain: the certificates as the server sends them, the site's own first."""

	def __init__(self):
		self.address = ""
		self.trusted = None            # None: can't be judged; problem says why
		self.problem = ""
		self.other_name = False        # an address was checked, and the certificate is for a name
		self.version = self.cipher = ""
		self.bits = 0
		self.http2 = False
		self.chain = []
		self.root = None
		self.accepts = {}              # "TLS 1.2" -> YES, NO, UNKNOWN; filled by finish()
		self.questions = {}            # "TLS 1.2" -> the step that asks the server

	def finish(self):
		"""Wait for the answers about the versions."""
		self.accepts = {name: self.questions[name].result() if name in self.questions else YES for name, _version in VERSIONS}


def _handshake(host, addresses, context, budget):
	sock, address = net.connect(addresses, 443, budget)
	try:
		sock.settimeout(budget.left())
		return context.wrap_socket(sock, server_hostname=host), address
	except BaseException:
		sock.close()
		raise


def _patient_handshake(host, addresses, context, budget):
	"""Once more if the server just drops the connection."""
	try:
		return _handshake(host, addresses, context, budget)
	except net.DROPPED:
		return _handshake(host, addresses, context, budget)


def _certificates(ders):
	result = []
	for der in (ders or [])[:10]:
		try:
			result.append(Certificate(der))
		except ValueError:
			pass
	return result


def _version_context(version):
	context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
	context.check_hostname = False
	context.verify_mode = ssl.CERT_NONE
	with warnings.catch_warnings():
		warnings.simplefilter("ignore")
		context.set_ciphers("ALL:@SECLEVEL=0")       # this side accepts everything: the question is what the server accepts
		context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
		context.maximum_version = version
		context.minimum_version = version
	return context


def accepts(host, addresses, version, budget):
	try:
		context = _version_context(version)
	except (ValueError, ssl.SSLError):
		return UNKNOWN
	for attempt in range(2):
		try:
			sock, _address = _handshake(host, addresses, context, budget)
		except (ssl.SSLEOFError, ConnectionError):
			if attempt:                # some servers just hang up on a version they don't know, but so does a bad line: ask twice
				return NO
		except ssl.SSLError:
			return NO
		except (OSError, net.SiteError):
			return UNKNOWN
		else:
			sock.close()
			return YES


def inspect(host, budget, together):
	"""The Encryption of a host; SiteError when it has none. The questions about versions may still be running: see Encryption.finish."""
	found = Encryption()
	addresses = net.resolve(host)
	budget.refusals.check(host, addresses)
	sock = None
	context = trust_context()
	context.set_alpn_protocols(["h2", "http/1.1"])
	try:
		try:
			sock, found.address = _patient_handshake(host, addresses, context, budget)
		except ssl.SSLCertVerificationError as exc:
			if exc.verify_code != WRONG_ADDRESS:
				raise
			context.check_hostname = False          # normal for an address: judge the issuer alone
			sock, found.address = _patient_handshake(host, addresses, context, budget)
			found.other_name = True
		found.trusted = True
	except ssl.SSLCertVerificationError as exc:
		if has_trust_store():
			found.trusted = False
			found.problem = TRUST.get(exc.verify_code, clean(exc.verify_message, 160))
		else:
			found.problem = "this server has no list of recognised issuers"
	except OSError as exc:
		if isinstance(exc, TimeoutError):
			raise net.SiteError("no encrypted connection: no answer in time") from None
		found.problem = f"the checked connection failed: {net.reason(exc)}"
	if sock is None:
		context = net.fetch_context()
		context.set_alpn_protocols(["h2", "http/1.1"])
		try:
			sock, found.address = _patient_handshake(host, addresses, context, budget)
		except OSError as exc:
			raise net.SiteError(f"no encrypted connection: {net.reason(exc)}") from None
	try:
		found.version = (sock.version() or "").replace("TLSv", "TLS ")
		found.cipher, _protocol, found.bits = sock.cipher() or ("", "", 0)
		found.http2 = sock.selected_alpn_protocol() == "h2"
		found.chain = _certificates(sock.get_unverified_chain())
		if found.trusted:
			complete = _certificates(sock.get_verified_chain())
			found.root = complete[-1] if complete else None
	finally:
		sock.close()
	found.questions = {name: together.start(accepts, host, [found.address], version, budget) for name, version in VERSIONS if name != found.version}
	return found
