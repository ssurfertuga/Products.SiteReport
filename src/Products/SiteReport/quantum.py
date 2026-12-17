"""Whether a server offers a key exchange that future quantum computers can't break: X25519MLKEM768, the one browsers use.

Asked with a first message of TLS 1.3 written here, so that it doesn't depend on this computer's OpenSSL. The message names only this method and
sends no key for it. A server that offers it asks for the key (HelloRetryRequest); another one ends the connection with an alert.
"""

import os
import struct

from Products.SiteReport import net
from Products.SiteReport.net import SiteError

GROUP = 0x11EC
NAME = "X25519MLKEM768"
MOST = 16 * 1024 + 5         # bytes of one record


def _extension(kind, data):
	return struct.pack(">HH", kind, len(data)) + data


def client_hello(host):
	extensions = b""
	if not net.as_address(host):
		name = host.encode("ascii")
		extensions += _extension(0, struct.pack(">HBH", len(name) + 3, 0, len(name)) + name)
	signatures = bytes.fromhex("0403050306030804080508060401050106010807")
	extensions += _extension(10, struct.pack(">HH", 2, GROUP)) + _extension(13, struct.pack(">H", len(signatures)) + signatures)
	extensions += _extension(43, b"\x02\x03\x04") + _extension(51, b"\x00\x00")          # only TLS 1.3, and no key yet
	body = b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + b"\x00\x06\x13\x01\x13\x02\x13\x03" + b"\x01\x00" + struct.pack(">H", len(extensions)) + extensions
	message = b"\x01" + len(body).to_bytes(3, "big") + body
	return b"\x16\x03\x01" + struct.pack(">H", len(message)) + message


def chosen_group(record):
	"""The number of the key exchange in a ServerHello or HelloRetryRequest; None when the record has none."""
	try:
		if record[0] != 22 or record[5] != 2:
			return None
		at = 5 + 4 + 2 + 32
		at += 1 + record[at] + 3
		end = at + 2 + struct.unpack_from(">H", record, at)[0]
		at += 2
		while at + 4 <= min(end, len(record)):
			kind, length = struct.unpack_from(">HH", record, at)
			if kind == 51:
				return struct.unpack_from(">H", record, at + 4)[0]
			at += 4 + length
	except (IndexError, struct.error):
		pass
	return None


def _read_record(sock, budget):
	data, wanted = b"", 5
	while len(data) < wanted:
		sock.settimeout(budget.left())
		piece = sock.recv(min(4096, wanted - len(data)))
		if not piece:
			raise SiteError("the server closed the connection")
		data += piece
		if wanted == 5 and len(data) == 5:
			wanted = min(MOST, 5 + struct.unpack(">H", data[3:5])[0])
	return data


def offered(host, budget):
	"""True or False; SiteError when the answer tells nothing."""
	addresses = net.resolve(host)
	budget.refusals.check(host, addresses)
	sock, _address = net.connect(addresses, 443, budget)
	try:
		sock.settimeout(budget.left())
		sock.sendall(client_hello(host))
		record = _read_record(sock, budget)
	except OSError as exc:
		raise SiteError(f"no answer to the question: {net.reason(exc)}") from None
	finally:
		sock.close()
	if record[0] == 21:
		return False
	if record[0] != 22:
		raise SiteError("the server gave an answer that is not TLS")
	return chosen_group(record) == GROUP
