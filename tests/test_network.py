"""Network and mail: what is said about simulated DNS records and registries."""

import datetime
import json
import unittest
from unittest import mock

import sites
from Products.SiteReport import mail
from Products.SiteReport import names
from Products.SiteReport import net
from Products.SiteReport import network
from Products.SiteReport import registry
from Products.SiteReport import report
from test_report import Base

SOA = "ns.example. h.example. 1 2 3 4 5"
KEY = "256 3 8 AwEAAcw="
DNS, IPV4 = (f"https://data.iana.org/rdap/{kind}.json" for kind in ("dns", "ipv4"))


def soon(days):
	return (datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=days)).isoformat().replace("+00:00", "Z")


def entity(role, name, kind="org"):
	return {"roles": [role], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["kind", {}, "text", kind], ["fn", {}, "text", name]]]}


def registries(**changes):
	return {
		DNS: {"services": [[["example"], ["http://plain.test/", "https://registry.test/rdap"]]]},
		IPV4: {"services": [[["93.0.0.0/8"], ["https://wide.test/"]], [["93.184.0.0/16"], ["https://near.test/"]]]},
		"https://registry.test/rdap/domain/site.example": {
			"status": ["client transfer prohibited"], "entities": [entity("registrant", "Some Person", "individual"), entity("registrar", "Good Names Ltd")],
			"events": [{"eventAction": "registration", "eventDate": "2001-02-03T04:05:06Z"}, {"eventAction": "expiration", "eventDate": soon(200)}], **changes,
		},
		f"https://near.test/ip/{sites.PUBLIC}": {
			"name": "NET-1", "country": "de", "startAddress": "93.184.215.0", "endAddress": "93.184.215.255", "entities": [entity("registrant", "Big Hosting GmbH")],
		},
	}


class Rows(Base):
	def network(self, records=None, **options):
		return self.rows(self.check(sites.answer(), records={"site.example SOA": [SOA], **(records or {})}, **options), "network")

	def mail(self, records=None, **options):
		return self.rows(self.check(sites.answer(), records={"site.example SOA": [SOA], **(records or {})}, **options), "mail")

	def test_network(self):
		rows = self.network({
			"site.example NS": ["b.example.", "a.example."], "site.example DS": ["1 8 2 " + "00" * 32], "site.example DNSKEY": [KEY], "secure": ["site.example"],
			"14.215.184.93.in-addr.arpa PTR": ["host.example."], "14.215.184.93.origin.asn.cymru.com TXT": ['"64500 64501 | 93.184.215.0/24 | DE | ripencc | 2008-06-02"'],
		}, registries=registries())
		self.assertEqual({n: rows[n]["value"] for n in ("IPv4 addresses", "Points back to", "Network owner", "Name servers", "Registrar", "Registered", "Transfer lock")}, {
			"IPv4 addresses": sites.PUBLIC, "Points back to": f"{sites.PUBLIC}: host.example", "Network owner": "Big Hosting GmbH (AS64500)",
			"Name servers": "a.example, b.example", "Registrar": "Good Names Ltd", "Registered": "2001-02-03", "Transfer lock": "on",
		})
		self.assertEqual(rows["Network owner"]["source"], "addresses 93.184.215.0 to 93.184.215.255, registered in DE")
		self.assertEqual([rows[n]["rating"] for n in ("IPv6 addresses", "Name servers", "DNSSEC", "Expires")], ["improve", "good", "good", "good"])
		self.assertEqual(rows["Registered by"]["value"], "Some Person")

	def test_networks_show_no_persons(self):
		data = registries()
		data[f"https://near.test/ip/{sites.PUBLIC}"]["entities"] = [entity("registrant", "Some Person", "individual")]
		self.assertEqual(self.network(registries=data)["Network owner"]["value"], "NET-1")

	def test_dnssec(self):
		ds = {"site.example SOA": [SOA], "site.example DS": ["1 8 2 " + "00" * 32]}
		for records, rating, value in (
			({**ds, "secure": ["site.example"]}, "good", "signed, and the signatures are right"), (ds, "good", "signed"), ({}, "improve", "not signed"),
			({**ds, "failing": ["site.example"]}, "problem", "the signatures are wrong"),
		):
			row = self.network(records)["DNSSEC"]
			self.assertEqual((row["rating"], row["value"]), (rating, value), records)

	def test_wrong_signatures_need_proof(self):
		silent, failed = net.SiteError("the name servers gave no answer"), names.ServerFailure("the name servers failed to answer")
		yes, verified, no = names.Found("site.example", ["x"]), names.Found("site.example", ["x"], True), names.Found()

		def signature(**answers):
			"""answers: SOA, DS with verification, SOA_, DS_ without; a list is used up one by one."""
			def ask(name, kind, verify=True):
				answer = answers[kind if verify else kind + "_"]
				answer = answer.pop(0) if isinstance(answer, list) else answer
				if isinstance(answer, Exception):
					raise answer
				return answer
			return network.signature(ask, "site.example")

		self.assertEqual(signature(SOA=failed, SOA_=yes), network.BROKEN)
		self.assertEqual(signature(SOA=verified), network.SIGNED)
		for error in (silent, failed):                              # only the question for DS fails: some name servers do that
			self.assertEqual(signature(SOA=yes, SOA_=yes, DS=error, DS_=yes), network.UNVERIFIED)
			self.assertEqual(signature(SOA=yes, SOA_=yes, DS=error, DS_=no), network.UNSIGNED)
		self.assertEqual(signature(SOA=yes, SOA_=verified, DS=failed), network.SIGNED)          # systemd-resolved: passes the confirmation on only this way
		for answers in ({"SOA": [failed, yes], "SOA_": yes}, {"SOA": silent}, {"SOA": failed, "SOA_": no}, {"SOA": yes, "SOA_": silent, "DS": silent, "DS_": silent}):
			with self.assertRaises(net.SiteError):                  # could not be checked
				signature(**answers)

	def test_registration(self):
		for events, rating in (([{"eventAction": "expiration", "eventDate": soon(-2)}], "problem"), ([{"eventAction": "expiration", "eventDate": soon(5)}], "improve")):
			self.assertEqual(self.network(registries=registries(events=events))["Expires"]["rating"], rating)
		self.assertIn("no RDAP", self.network(registries={DNS: {"services": []}})["Registration"]["source"])
		self.assertIn("gives no answer", self.network(registries={DNS: net.SiteError("the registry gives no answer now")})["Registration"]["source"])

	def test_holder(self):
		def card(name, *organisation):
			found = entity("registrant", name, "individual")
			found["vcardArray"][1] += [["org", {}, "text", text] for text in organisation] + [["email", {}, "text", "person@mail.example"], ["tel", {}, "uri", "tel:+1.5550100"]]
			return {"entities": [found]}

		link = {"links": [{"rel": "self", "href": "https://registry.test/"}, {"rel": "related", "href": "https://registrar.test/domain/SITE.EXAMPLE"}]}
		cases = (
			(card("Some Person", "Some Company"), "Some Person, Some Company", ""), (card("Same Name", "Same Name"), "Same Name", ""), (card("REDACTED FOR PRIVACY", "Some Foundation"), "Some Foundation", ""),
			(card("DATA REDACTED", "DATA REDACTED"), "hidden by the registry or the registrar", ""), (card(""), "hidden by the registry or the registrar", ""), (card("Registration Private", "Sample Proxy, LLC"), "Registration Private, Sample Proxy, LLC", "probably a privacy service that stands in for the real holder"),
			({"entities": []}, "not stated", ""), ({"entities": "x"}, "not stated", ""), (None, "not stated", ""), (net.SiteError("the registry gives no answer now"), "could not be checked", "the registrar's service: the registry gives no answer now"),
		)
		for answer, value, source in cases:
			with self.subTest(value=value):
				data = {**registries(entities=[entity("registrar", "Good Names Ltd")], **link), "https://registrar.test/domain/SITE.EXAMPLE": answer}
				result = self.check(sites.answer(), records={"site.example SOA": [SOA]}, registries=data)
				found = self.rows(result, "network")
				self.assertEqual((found["Registered by"]["value"], found["Registered by"]["source"], found["Registrar"]["value"]), (value, source, "Good Names Ltd"))
				self.assertNotRegex(json.dumps(result), "mail.example|5550100")
		for links in ("x", [1, {}], [{"rel": "related", "href": 5}], [{"rel": "related", "href": "http://registrar.test/"}]):
			self.assertEqual(self.network(registries=registries(entities=[], links=links))["Registered by"]["value"], "not stated")

	def test_strange_registries(self):
		for changes in (
			{"entities": "x", "events": 5, "status": {}}, {"entities": [1, {"roles": 3}, {"roles": ["registrar"], "vcardArray": ["vcard", [[1], "fn", ["fn", {}, "text", ["a"]]]]}]},
			{"events": [{"eventAction": ["x"]}, {"eventAction": "expiration", "eventDate": "soon"}, {"eventAction": "expiration", "eventDate": 5}], "status": [None, 1], "entities": []},
		):
			self.assertEqual(self.network(registries=registries(**changes))["Registrar"]["value"], "not stated")
		for directory in ({}, {"services": 5}, {"services": [["a"]]}, {"services": [[["example"], [None]]]}):
			self.assertEqual(self.network(registries={DNS: directory})["Registration"]["value"], "not available")

	def test_no_answers_dont_stop_the_report(self):
		result = self.check(sites.answer(), records={f"{n} {k}": None for n in ("site.example", "_dmarc.site.example", "_mta-sts.site.example", "_smtp._tls.site.example") for k in ("SOA", "NS", "DS", "DNSKEY", "CAA", "MX", "TXT")})
		self.assertEqual((result["state"], [s["id"] for s in result["sections"]]), (report.DONE, ["warnings", "overview", "network", "servers", "encryption", "certificate", "chain", "mail", "security", "sharing", "technology"]))
		self.assertIn("could not be checked", [r["value"] for r in self.rows(result, "mail").values()])

	def test_caa(self):
		for records, value in (({"example CAA": ['0 issue "x.example"']}, "not set"), ({"site.example CAA": ['0 issue "ca.example; a=b"', '0 issuewild ";"']}, "ca.example"), ({"site.example CAA": ['0 issue ";"']}, "nobody")):
			self.assertEqual(self.rows(self.check(sites.answer(), records=records), "encryption")["Allowed issuers (CAA)"]["value"], value)

	def test_mail_servers(self):
		self.assertEqual(self.mail()["Mail servers (MX)"]["rating"], "info")
		self.assertEqual(self.mail({"site.example MX": ["0 ."]})["Mail servers (MX)"]["value"], "none: the domain says that it takes no mail")
		records = {"site.example MX": ["20 b.example.", "10 a.example."]}
		self.assertEqual(self.mail(records)["Mail servers (MX)"]["value"], "a.example (10), b.example (20)")
		row = self.mail(records, dns={"b.example": ["10.0.0.1"]})["Mail servers (MX)"]
		self.assertEqual(row["rating"], "problem")
		self.assertIn("No public address was found for b.example", row["advice"])
		self.assertNotIn("10.0.0.1", json.dumps(row))

	def test_spf(self):
		many = {f"s{n}.example TXT": ['"v=spf1 a mx ~all"'] for n in range(6)}
		for record, rating in (
			("v=spf1 mx -all", "good"), ("v=spf1 ~all", "good"), ("v=spf1 ?all", "improve"), ("v=spf1 mx", "improve"), ("v=spf1 +all", "problem"), ("v=spf1 all", "problem"),
			("v=spf1 redirect=s1.example", "good"), ("v=spf1 " + " ".join(f"include:s{n}.example" for n in range(6)) + " -all", "problem"),
			("v=spf1 include:site.example -all", "good"), ("v=spf1 include:%{i}.example include:localhost include:10.0.0.1 -all", "good"), ("v=spf10 -all", "improve"),
		):
			with self.subTest(record=record):
				self.assertEqual(self.mail({"site.example TXT": [f'"{record}"', '"other=1"'], **many})["Allowed senders (SPF)"]["rating"], rating)
		self.assertEqual(self.mail({"site.example TXT": ['"v=spf1 -all"', '"v=spf1 ~all"']})["Allowed senders (SPF)"]["value"], "2 records")

	def test_dmarc(self):
		for record, rating in (("v=DMARC1; p=reject", "good"), ("v=DMARC1;p=Quarantine", "good"), ("v=DMARC1; p=none; rua=mailto:a@b.example", "improve"), ("v=DMARC1; x", "problem"), ("v=DMARC12; p=reject", "improve")):
			self.assertEqual(self.mail({"_dmarc.site.example TXT": [json.dumps(record)]})["Faked mail (DMARC)"]["rating"], rating, record)

	def test_policy_for_mail_transport(self):
		records = {"site.example MX": ["10 mx.example."], "_mta-sts.site.example TXT": ['"v=STSv1; id=1"'], "_smtp._tls.site.example TXT": ['"v=TLSRPTv1; rua=mailto:a@b.example"']}
		for mode, rating in (("enforce", "good"), ("testing", "improve"), ("wrong", "improve")):
			secure = sites.Server(lambda request, mode=mode: sites.answer(f"version: STSv1\r\nmode: {mode}\r\n"), self.authority.server_context(names=["site.example", "mta-sts.site.example"]))
			plain = sites.Server(lambda request: sites.answer())
			self.addCleanup(secure.close)
			self.addCleanup(plain.close)
			result = report.new("site.example")
			with sites.internet(plain, secure, self.authority, records={"site.example SOA": [SOA], **records}):
				report.run("site.example", {"seconds": 20, "agent": "Tester"}, result.update)
			rows = self.rows(result, "mail")
			self.assertEqual((rows["Encrypted delivery (MTA-STS)"]["rating"], rows["Reports on delivery (TLS-RPT)"]["value"]), (rating, "on"), mode)
		row = self.mail(records)["Encrypted delivery (MTA-STS)"]          # the certificate is for another name
		self.assertEqual((row["value"], row["rating"]), ("announced, but not usable", "improve"))

	def test_dane(self):
		records = {"site.example MX": ["10 mx.example."], "_25._tcp.mx.example TLSA": ["3 1 1 " + "00" * 32]}
		self.assertEqual(self.mail(records)["Encrypted delivery (DANE)"]["rating"], "info")
		rows = self.mail({**records, "secure": ["_25._tcp.mx.example"]})
		self.assertEqual((rows["Encrypted delivery (DANE)"]["rating"], rows["Encrypted delivery (MTA-STS)"]["rating"]), ("good", "info"))

	def test_nothing_is_asked_about_private_names(self):
		with mock.patch.object(report, "_ask_about") as asked:
			result = self.check(sites.answer(), dns={"site.example": ["10.0.0.1"]})
		self.assertEqual((result["state"], asked.called), (report.FAILED, False))

	def test_records_for_the_zmi(self):
		records = self.check(sites.answer(), records={"site.example NS": ["a.example."]})["records"]
		self.assertIn({"name": "site.example", "type": "NS", "answer": "a.example."}, records)


class Names(unittest.TestCase):
	def ask(self, records, work, *args):
		with sites.internet(records=records):
			return work(names.Names(net.Budget(5)), *args)

	def test_domain(self):
		domain = names.Names.domain
		self.assertEqual(self.ask({"site.co.example SOA": [SOA]}, domain, "a.b.site.co.example"), "site.co.example")
		self.assertEqual(self.ask({"www.site.example SOA": [SOA], "www.site.example CNAME": ["site.example"], "site.example SOA": [SOA]}, domain, "www.site.example"), "site.example")
		self.assertEqual(self.ask({"example SOA": [SOA]}, domain, "www.site.example"), "www.site.example")

	def test_dmarc_of_the_domain_above(self):
		records = {"_dmarc.site.example TXT": ['"v=DMARC1; p=reject; sp=none"']}
		self.assertEqual(self.ask(records, mail.dmarc, "shop.site.example")["policy"], "none")
		self.assertEqual(self.ask(records, mail.dmarc, "site.example")["policy"], "reject")

	def test_spf_loops_end(self):
		records = {f"s{n}.example TXT": [f'"v=spf1 include:s{(n + 1) % 50}.example -all"'] for n in range(50)}
		self.assertEqual(self.ask(records, mail.spf, "s0.example")["questions"], 11)

	def test_strange_network_answers(self):
		for text in ('""', '"x | y"', '"NA | | "', '"99999999999999 | a"', '"| | |"'):
			with sites.internet(records={"1.1.1.1.origin.asn.cymru.com TXT": [text]}):
				self.assertEqual(network.autonomous_system(names.Names(net.Budget(5)).ask, "1.1.1.1"), "")

	def test_directory_is_read_once(self):
		with sites.internet(registries=registries()), mock.patch.object(registry, "fetch_json", side_effect=registry.fetch_json) as fetch:
			for _number in range(3):
				registry.look_up("site.example", net.Budget(5), "Tester")
			self.assertEqual([c.args[0] for c in fetch.call_args_list].count(DNS), 1)
