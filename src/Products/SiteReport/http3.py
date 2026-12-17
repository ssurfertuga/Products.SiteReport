"""HTTP/3: whether a site announces it, and whether anything answers there.

HTTP/3 runs over QUIC, on UDP. The question is one packet with a version that doesn't exist (the standard keeps such numbers free for this): a QUIC server
answers with the versions it knows. That proves QUIC, not a complete HTTP/3 request.
"""

import os
import re
import socket

import dns.rdtypes.svcbbase

from Products.SiteReport import net
from Products.SiteReport.net import SiteError
from Products.SiteReport.rows import GOOD
from Products.SiteReport.rows import INFO
from Products.SiteReport.rows import row
from Products.SiteReport.rows import settled
from Products.SiteReport.rows import unknown

NAME = "HTTP/3"
VERSION = b"\x1a\x2a\x3a\x4a"
SIZE = 1200                  # a smaller packet gets no answer
SECONDS = 2                  # for one answer; asked twice
ALPN = dns.rdtypes.svcbbase.ParamKey.ALPN


def packet(target, source):
	start = b"\xc0" + VERSION + bytes([len(target)]) + target + bytes([len(source)]) + source
	return start + bytes(SIZE - len(start))


def is_answer(data, target, source):
	"""A list of versions (Version Negotiation) for exactly this packet: the two connection ids come back exchanged."""
	head = bytes([len(source)]) + source + bytes([len(target)]) + target
	return len(data) >= 5 + len(head) + 4 and bool(data[0] & 0x80) and data[1:5] == bytes(4) and data[5:5 + len(head)] == head


def open_socket(address):
	"""A UDP socket that only takes packets of this address."""
	sock = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM)
	try:
		sock.connect((address, 443))
	except OSError:
		sock.close()
		raise
	return sock


def answers(host, budget):
	"""Whether QUIC answers on UDP port 443 of the host."""
	addresses = net.resolve(host)
	budget.refusals.check(host, addresses)
	target, source = os.urandom(8), os.urandom(8)
	for address in (addresses[0], next((a for a in addresses if ":" not in a), addresses[0])):          # the second time over IPv4, if there is one
		try:
			with open_socket(address) as sock:
				sock.settimeout(budget.left(SECONDS))
				sock.send(packet(target, source))
				if is_answer(sock.recv(2048), target, source):
					return True
		except OSError:
			pass
	return False


def in_dns(ask, host):
	"""Whether the DNS announces it, with a record of the type HTTPS."""
	for record in ask(host, "HTTPS").records:
		found = record.params.get(ALPN) if record.priority else None
		if any(i == b"h3" or i.startswith(b"h3-") for i in getattr(found, "ids", ())):
			return True
	return False


def http3_row(answer, record, reply):
	"""answer: that of the start page. record, reply: the steps of in_dns and answers."""
	places = ["the header Alt-Svc"] if re.search(r'\bh3(-\d+)?=', answer.header("Alt-Svc")) else []
	if settled(record)[0]:
		places.append("the DNS (record HTTPS)")
	heard, why = settled(reply)
	source = f"announced in {' and '.join(places)}" if places else ""
	if places and heard:
		return row(NAME, "announced, and it answers on UDP port 443", GOOD, "", "", source)
	if places:
		return row(NAME, "announced, but there was no answer to our question", INFO, "", "", f"{source}; a firewall can be the reason, also that of this server")
	if heard:
		return row(NAME, "answers on UDP port 443, but the site doesn't announce it", INFO, "Optional: announce it in the header Alt-Svc or in the DNS, so that browsers use it.")
	if heard is None:
		return unknown(NAME, why)
	return row(NAME, "not found", INFO, "", "", "not announced, and no answer on UDP port 443")
