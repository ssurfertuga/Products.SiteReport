"""Simulated sites for the tests: servers on this computer that the product reaches as if they were on the internet."""

import contextlib
import datetime
import os
import socket
import ssl
import tempfile
import threading
import time
from unittest import mock

import dns.rdata
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from Products.SiteReport import http3
from Products.SiteReport import names as names_module
from Products.SiteReport import net
from Products.SiteReport import registry
from Products.SiteReport import tls

PUBLIC = "93.184.215.14"
NOW = datetime.datetime.now(datetime.UTC)


def _name(text):
	return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def certificate(subject, names=(), issuer=None, days=90, authority=False):
	"""(certificate, key); issuer is such a pair, None signs itself."""
	key = ec.generate_private_key(ec.SECP256R1())
	builder = x509.CertificateBuilder().subject_name(_name(subject)).public_key(key.public_key()).serial_number(x509.random_serial_number())
	builder = builder.issuer_name(issuer[0].subject if issuer else _name(subject))
	builder = builder.not_valid_before(NOW - datetime.timedelta(days=100)).not_valid_after(NOW + datetime.timedelta(days=days))
	builder = builder.add_extension(x509.BasicConstraints(ca=authority, path_length=None), critical=True)
	if names:
		builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
	return builder.sign(issuer[1] if issuer else key, hashes.SHA256()), key


class Authority:
	"""A root and an intermediate, and the files a server needs."""

	def __init__(self):
		self.root = certificate("Test Root", authority=True)
		self.middle = certificate("Test Intermediate", issuer=self.root, authority=True)
		self.folder = tempfile.mkdtemp(prefix="sitereport-")
		self.root_file = self._write("root.pem", self.root[0].public_bytes(serialization.Encoding.PEM))

	def _write(self, name, data):
		path = os.path.join(self.folder, name)
		with open(path, "wb") as stream:
			stream.write(data)
		return path

	def server_context(self, host="site.example", days=90, chain=True, own=False, least=None, most=None, names=None):
		cert, key = certificate(host, names or [host], None if own else self.middle, days)
		pem = cert.public_bytes(serialization.Encoding.PEM) + (self.middle[0].public_bytes(serialization.Encoding.PEM) if chain and not own else b"")
		pem += key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
		context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
		context.load_cert_chain(self._write("server.pem", pem))
		context.set_ciphers("ALL:@SECLEVEL=0")
		context.minimum_version = least or ssl.TLSVersion.TLSv1_2
		context.maximum_version = most or ssl.TLSVersion.MAXIMUM_SUPPORTED
		return context

	def trust(self):
		context = ssl.create_default_context(cafile=self.root_file)
		context.verify_flags &= ~ssl.VERIFY_X509_STRICT
		return context


class Server:
	"""Answers every connection by reply(request bytes) -> bytes, or an iterable of pieces."""

	def __init__(self, reply, context=None):
		self.reply, self.context, self.requests = reply, context, []
		self.listener = socket.create_server(("127.0.0.1", 0))
		self.port = self.listener.getsockname()[1]
		threading.Thread(target=self._serve, daemon=True).start()

	def _serve(self):
		while True:
			try:
				sock, _address = self.listener.accept()
			except OSError:
				return
			threading.Thread(target=self._talk, args=(sock,), daemon=True).start()

	def _talk(self, sock):
		with contextlib.suppress(OSError):
			sock.settimeout(10)
			if self.context is not None:
				sock = self.context.wrap_socket(sock, server_side=True)
			request = b""
			while b"\r\n\r\n" not in request:
				piece = sock.recv(4096)
				if not piece:
					return
				request += piece
			self.requests.append(request)
			answer = self.reply(request)
			for piece in [answer] if isinstance(answer, bytes) else answer:
				sock.sendall(piece)
			if self.context is not None:
				sock.unwrap()
		sock.close()

	def close(self):
		self.listener.close()


def answer(body="<!doctype html><html lang=en><title>Test</title>", status="200 OK", headers=()):
	body = body if isinstance(body, bytes) else body.encode()
	lines = [f"HTTP/1.1 {status}", "Content-Type: text/html; charset=utf-8", f"Content-Length: {len(body)}", *headers]
	return "\r\n".join(lines).encode("latin-1") + b"\r\n\r\n" + body


def slowly(data, pause=0.2):
	for number in range(len(data)):
		yield data[number:number + 1]
		time.sleep(pause)


@contextlib.contextmanager
def internet(http=None, https=None, authority=None, names=None, records=None, registries=None, quic=None):
	"""In this block every name leads to the given servers. names: host -> addresses, for those that differ.

	records: {"name TYPE": [records as text]}, or None for "no answer"; a name in the list secure has verified answers, one in the list failing only a failure (SERVFAIL) while signatures are verified.
	registries: {address: answer of the registry}. quic: port on this computer that answers questions over UDP; None: nothing answers.
	"""
	dialled = []
	records = records or {}

	def query(name, kind, seconds, verify=True):
		found = records.get(f"{name} {kind}", [])
		if verify and name in records.get("failing", ()):
			raise names_module.ServerFailure("the name servers failed to answer")
		if found is None and verify:
			raise net.SiteError("the name servers gave no answer")
		owner = records.get(f"{name} CNAME", [name])[0]
		made = [dns.rdata.from_text("IN", kind, text) for text in found or (["ns.example. h.example. 1 2 3 4 5"] if found is None else [])]
		return names_module.Found(owner, made, name in records.get("secure", ()))

	def fetch_json(url, budget, agent):
		answer = (registries or {}).get(url)
		if isinstance(answer, Exception):
			raise answer
		return answer

	def dial(address, port, timeout):
		dialled.append((address, port))
		server = {80: http, 443: https}[port]
		if server is None:
			raise ConnectionRefusedError()
		return socket.create_connection(("127.0.0.1", server.port), timeout)

	def open_socket(address):
		if quic is None:
			raise ConnectionRefusedError()
		sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
		sock.connect(("127.0.0.1", quic))
		return sock

	patches = [
		mock.patch.object(http3, "open_socket", open_socket),
		mock.patch.object(net, "lookup", lambda host: (names or {}).get(host, [PUBLIC])),
		mock.patch.object(net, "dial", dial),
		mock.patch.object(names_module, "query", query),
		mock.patch.object(registry, "fetch_json", fetch_json),
		mock.patch.object(registry, "_directories", {}),
	]
	if authority is not None:
		patches.append(mock.patch.object(tls, "trust_context", authority.trust))
	with contextlib.ExitStack() as stack:
		for patch in patches:
			stack.enter_context(patch)
		yield dialled
