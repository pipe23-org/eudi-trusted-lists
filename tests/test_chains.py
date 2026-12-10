import base64
import hashlib
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

import chains
import check

PERSON = b"certificate-of-a-natural-person"
SEAL = b"certificate-of-an-organisation"
UNKNOWN_SEAL = b"certificate-the-responder-does-not-know"
SILENT_SEAL = b"certificate-whose-responder-is-silent"
WITHOUT_RESPONDER = b"certificate-without-an-ocsp-responder"
ENTRY_PERSON = b"entry-certificate-of-a-natural-person"
WITHOUT_ADDRESS = b"certificate-without-a-ca-issuers-address"
WITH_LDAP_ADDRESS = b"certificate-with-an-ldap-ca-issuers-address"
CA = b"certificate-of-the-issuer"
OTHER = b"certificate-of-another-authority"
ADDRESS = "https://ca.example/bundle"
BUNDLE = b"der-bundle-of-two-certificates"
PEM_BUNDLE = b"-----BEGIN PKCS7-----\npem-bundle\n-----END PKCS7-----\n"
SKI = b"\x11\x22\x33\x44\x55"
AKI = b"\x66\x77\x88\x99\x00"
UNLISTED = b"\xaa\xbb\xcc\xdd\xee"
GOOD = "https://ocsp.example/good"
REVOKED = "https://ocsp.example/revoked"
UNKNOWN = "https://ocsp.example/unknown"
SILENT = "https://ocsp.example/silent"
UPDATE = "Dec 10 05:06:40 2026 GMT"
LIST_ADDRESS = "https://trust.example/lists/wallet-providers.json"
ANSWERS = {
    GOOD: f"certificate.pem: good\n\tThis Update: {UPDATE}\n",
    REVOKED: (
        f"certificate.pem: revoked\n\tThis Update: {UPDATE}\n"
        "\tRevocation Time: Dec  1 00:00:00 2026 GMT\n"
    ),
    UNKNOWN: f"certificate.pem: unknown\n\tThis Update: {UPDATE}\n",
    SILENT: "",
}


def hexadecimal(value: bytes) -> str:
    """One key identifier as the colon-separated hexadecimal openssl prints."""
    return ":".join(f"{byte:02X}" for byte in value)


def listed(value: bytes) -> str:
    """One key identifier as the base64 a trusted list states."""
    return base64.b64encode(value).decode()


def pem(der: bytes) -> str:
    """One certificate as PEM."""
    return (
        "-----BEGIN CERTIFICATE-----\n"
        f"{base64.b64encode(der).decode()}\n"
        "-----END CERTIFICATE-----\n"
    )


def printed(
    subject: str,
    issuer: str,
    ca_issuers: str = "",
    ocsp: str = "",
    ski: bytes = b"",
    aki: bytes = b"",
    start: str = "2026-02-02 09:00:00Z",
    end: str = "2027-02-02 09:00:00Z",
) -> str:
    """What openssl prints for one certificate with the given names and extensions."""
    lines = [
        f"subject={subject}",
        f"issuer={issuer}",
        f"notBefore={start}",
        f"notAfter={end}",
    ]
    if ca_issuers or ocsp:
        lines.append("Authority Information Access: ")
    if ca_issuers:
        lines.append(f"    CA Issuers - URI:{ca_issuers}")
    if ocsp:
        lines.append(f"    OCSP - URI:{ocsp}")
    if ski:
        lines += ["X509v3 Subject Key Identifier: ", f"    {hexadecimal(ski)}"]
    if aki:
        lines += ["X509v3 Authority Key Identifier: ", f"    {hexadecimal(aki)}"]
    return "".join(f"{line}\n" for line in lines)


PRINTED = {
    PERSON: printed(
        "CN=ADA BYRON,GN=ADA,SN=BYRON,C=PT",
        "CN=CA G1,O=DigitalSign,C=PT",
        ca_issuers=ADDRESS,
        ocsp=GOOD,
    ),
    SEAL: printed(
        "CN=A SEAL,O=A Provider,C=PT",
        "CN=CA G1,O=DigitalSign,C=PT",
        ca_issuers=ADDRESS,
        ocsp=REVOKED,
    ),
    UNKNOWN_SEAL: printed(
        "CN=A SEAL,O=A Provider,C=PT",
        "CN=CA G1,O=DigitalSign,C=PT",
        ca_issuers=ADDRESS,
        ocsp=UNKNOWN,
    ),
    SILENT_SEAL: printed(
        "CN=A SEAL,O=A Provider,C=PT",
        "CN=CA G1,O=DigitalSign,C=PT",
        ca_issuers=ADDRESS,
        ocsp=SILENT,
    ),
    WITHOUT_RESPONDER: printed(
        "CN=A SEAL,O=A Provider,C=PT",
        "CN=CA G1,O=DigitalSign,C=PT",
        ca_issuers=ADDRESS,
    ),
    ENTRY_PERSON: printed(
        "CN=ADA BYRON,GN=ADA,SN=BYRON,C=PT",
        "CN=CA G1,O=DigitalSign,C=PT",
        ca_issuers=ADDRESS,
        ocsp=GOOD,
    ),
    WITHOUT_ADDRESS: printed("CN=A SEAL,C=PT", "CN=CA G1,O=DigitalSign,C=PT"),
    WITH_LDAP_ADDRESS: printed(
        "CN=A SEAL,C=PT",
        "CN=CA G1,O=DigitalSign,C=PT",
        ca_issuers="ldap://ca.example/cn=CA%20G1",
    ),
    CA: printed("CN=CA G1,O=DigitalSign,C=PT", "CN=ROOT,C=PT", ski=SKI, aki=AKI),
    OTHER: printed("CN=OTHER CA,O=Elsewhere,C=PT", "CN=ROOT,C=PT"),
}
BUNDLES = {BUNDLE: [OTHER, CA], PEM_BUNDLE: [OTHER, CA]}


def encoded(value: object) -> bytes:
    """One JWS segment: the value as JSON in unpadded base64url."""
    return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=")


def list_file(signer: bytes, named: list[bytes], held: list[bytes]) -> bytes:
    """A list file signed by one certificate, naming certificates in its own pointer and in one entry."""
    header = {"x5c": [listed(signer)]}
    payload = {
        "LoTE": {
            "ListAndSchemeInformation": {
                "PointersToOtherLoTE": [
                    {
                        "LoTELocation": LIST_ADDRESS,
                        "ServiceDigitalIdentities": [
                            {
                                "X509Certificates": [
                                    {"val": listed(der)} for der in named
                                ]
                            }
                        ],
                    }
                ]
            },
            "TrustedEntitiesList": [
                {
                    "TrustedEntityServices": [
                        {
                            "ServiceInformation": {
                                "ServiceDigitalIdentity": {
                                    "X509Certificates": [
                                        {"val": listed(der)} for der in held
                                    ]
                                }
                            }
                        }
                    ]
                }
            ],
        }
    }
    return b".".join([encoded(header), encoded(payload), b"signature"])


EUROPEAN = """<?xml version="1.0"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#"
    xmlns:ns3="http://uri.etsi.org/02231/v2/additionaltypes#">
  <SchemeInformation>
    <TSLSequenceNumber>399</TSLSequenceNumber>
    <ListIssueDateTime>2026-12-01T15:50:51Z</ListIssueDateTime>
    <SchemeTerritory>EU</SchemeTerritory>
  </SchemeInformation>
  <PointersToOtherTSL>
    <OtherTSLPointer>
      <TSLLocation>https://lists.example/pt.pdf</TSLLocation>
      <AdditionalInformation>
        <OtherInformation><SchemeTerritory>PT</SchemeTerritory></OtherInformation>
        <OtherInformation><ns3:MimeType>application/pdf</ns3:MimeType></OtherInformation>
      </AdditionalInformation>
    </OtherTSLPointer>
    <OtherTSLPointer>
      <TSLLocation>https://lists.example/pt.xml</TSLLocation>
      <AdditionalInformation>
        <OtherInformation><SchemeTerritory>PT</SchemeTerritory></OtherInformation>
        <OtherInformation>
          <ns3:MimeType>application/vnd.etsi.tsl+xml</ns3:MimeType>
        </OtherInformation>
      </AdditionalInformation>
    </OtherTSLPointer>
    <OtherTSLPointer>
      <TSLLocation>https://lists.example/el.xml</TSLLocation>
      <AdditionalInformation>
        <OtherInformation><SchemeTerritory>EL</SchemeTerritory></OtherInformation>
        <OtherInformation>
          <ns3:MimeType>application/vnd.etsi.tsl+xml</ns3:MimeType>
        </OtherInformation>
      </AdditionalInformation>
    </OtherTSLPointer>
    <OtherTSLPointer>
      <TSLLocation>https://lists.example/uk.xml</TSLLocation>
      <AdditionalInformation>
        <OtherInformation><SchemeTerritory>UK</SchemeTerritory></OtherInformation>
        <OtherInformation>
          <ns3:MimeType>application/vnd.etsi.tsl+xml</ns3:MimeType>
        </OtherInformation>
      </AdditionalInformation>
    </OtherTSLPointer>
  </PointersToOtherTSL>
</TrustServiceStatusList>
"""

PORTUGAL = f"""<?xml version="1.0"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLSequenceNumber>122</TSLSequenceNumber>
    <ListIssueDateTime>2026-10-27T16:06:35Z</ListIssueDateTime>
    <SchemeTerritory>PT</SchemeTerritory>
  </SchemeInformation>
  <TrustServiceProviderList>
    <TrustServiceProvider>
      <TSPInformation>
        <TSPName>
          <Name xml:lang="pt">DigitalSign Certificadora</Name>
          <Name xml:lang="en">DigitalSign - Certificadora Digital</Name>
        </TSPName>
      </TSPInformation>
      <TSPServices>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier
              >http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="en">CA G1</Name></ServiceName>
            <ServiceStatus
              >http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus>
            <StatusStartingTime>2021-03-25T00:00:00Z</StatusStartingTime>
            <ServiceDigitalIdentity>
              <DigitalId>
                <X509Certificate>{listed(CA)}</X509Certificate>
              </DigitalId>
            </ServiceDigitalIdentity>
          </ServiceInformation>
        </TSPService>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier
              >http://uri.etsi.org/TrstSvc/Svctype/RemoteQSigCDManagement/Q</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="en">CA G1 remote signing</Name></ServiceName>
            <ServiceStatus
              >http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus>
            <StatusStartingTime>2026-10-29T16:00:00Z</StatusStartingTime>
            <ServiceDigitalIdentity>
              <DigitalId><X509SKI>{listed(SKI)}</X509SKI></DigitalId>
            </ServiceDigitalIdentity>
          </ServiceInformation>
        </TSPService>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier
              >http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="en">ROOT</Name></ServiceName>
            <ServiceStatus
              >http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus>
            <StatusStartingTime>2016-06-30T22:00:00Z</StatusStartingTime>
            <ServiceDigitalIdentity>
              <DigitalId><X509SKI>{listed(AKI)}</X509SKI></DigitalId>
            </ServiceDigitalIdentity>
          </ServiceInformation>
        </TSPService>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier
              >http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="en">ANOTHER CA</Name></ServiceName>
            <ServiceStatus
              >http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn</ServiceStatus>
            <StatusStartingTime>2020-01-01T00:00:00Z</StatusStartingTime>
            <ServiceDigitalIdentity>
              <DigitalId><X509SKI>{listed(UNLISTED)}</X509SKI></DigitalId>
            </ServiceDigitalIdentity>
          </ServiceInformation>
        </TSPService>
      </TSPServices>
    </TrustServiceProvider>
  </TrustServiceProviderList>
</TrustServiceStatusList>
"""


def openssl(verify: int = 0) -> chains.Openssl:
    """A stand-in for the openssl command, with the given exit status of a verification."""

    def run(arguments: list[str], stdin: bytes) -> tuple[int, str]:
        if arguments[0] == "verify":
            return verify, ""
        if arguments[0] == "ocsp":
            answer = ANSWERS.get(arguments[arguments.index("-url") + 1], "")
            return (0 if answer else 1), answer
        if arguments[0] == "pkcs7":
            if stdin not in BUNDLES:
                return 1, ""
            return 0, "".join(pem(der) for der in BUNDLES[stdin])
        return (0, PRINTED[stdin]) if stdin in PRINTED else (1, "")

    return run


def fetch(bodies: dict[str, bytes]) -> check.Fetch:
    """A stand-in for a fetch that answers 200 with a given body and 404 otherwise."""

    def get(url: str) -> check.Response:
        if url not in bodies:
            return check.Response(404, b"Not Found")
        return check.Response(200, bodies[url])

    return get


class IssuerTest(unittest.TestCase):
    def test_the_certificate_of_a_bundle_whose_subject_is_the_issuer_name(self) -> None:
        self.assertEqual(
            chains.issuer_certificate(
                ADDRESS,
                "CN=CA G1,O=DigitalSign,C=PT",
                fetch({ADDRESS: BUNDLE}),
                openssl(),
            ),
            CA,
        )

    def test_a_pem_bundle(self) -> None:
        self.assertEqual(
            chains.issuer_certificate(
                ADDRESS,
                "CN=CA G1,O=DigitalSign,C=PT",
                fetch({ADDRESS: PEM_BUNDLE}),
                openssl(),
            ),
            CA,
        )

    def test_one_der_certificate(self) -> None:
        self.assertEqual(
            chains.issuer_certificate(
                ADDRESS,
                "CN=CA G1,O=DigitalSign,C=PT",
                fetch({ADDRESS: CA}),
                openssl(),
            ),
            CA,
        )

    def test_one_pem_certificate(self) -> None:
        self.assertEqual(
            chains.issuer_certificate(
                ADDRESS,
                "CN=CA G1,O=DigitalSign,C=PT",
                fetch({ADDRESS: pem(CA).encode()}),
                openssl(),
            ),
            CA,
        )


class SignatureTest(unittest.TestCase):
    def test_openssl_accepts_the_signature(self) -> None:
        self.assertEqual(chains.verified(PERSON, CA, openssl()), "verified")

    def test_openssl_rejects_the_signature(self) -> None:
        self.assertEqual(chains.verified(PERSON, CA, openssl(verify=2)), "failed")


class RevocationTest(unittest.TestCase):
    def test_a_good_answer_and_its_update_time(self) -> None:
        self.assertEqual(
            chains.revocation(PERSON, CA, GOOD, openssl()),
            {
                "answer": "good",
                "this_update": UPDATE,
                "responder_signature": "not verified",
            },
        )

    def test_a_revoked_answer(self) -> None:
        self.assertEqual(
            chains.revocation(SEAL, CA, REVOKED, openssl())["answer"], "revoked"
        )

    def test_an_unknown_answer(self) -> None:
        self.assertEqual(
            chains.revocation(UNKNOWN_SEAL, CA, UNKNOWN, openssl())["answer"], "unknown"
        )

    def test_a_responder_that_answers_nothing(self) -> None:
        self.assertEqual(
            chains.revocation(SILENT_SEAL, CA, SILENT, openssl()),
            {"reason": "the OCSP responder gave no answer"},
        )

    def test_a_certificate_without_a_responder(self) -> None:
        self.assertEqual(
            chains.revocation(WITHOUT_RESPONDER, CA, "", openssl()),
            {"reason": "no OCSP responder in the certificate"},
        )

    def test_a_certificate_whose_issuer_was_not_read(self) -> None:
        record = chains.chain(
            WITHOUT_ADDRESS,
            fetch({}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertEqual(
            record["revocation"], {"reason": "the issuer certificate was not read"}
        )

    def test_the_responder_is_asked_with_the_certificate_and_its_issuer(self) -> None:
        asked: list[tuple[list[str], bytes, bytes]] = []

        def run(arguments: list[str], stdin: bytes) -> tuple[int, str]:
            asked.append(
                (
                    arguments,
                    Path(arguments[arguments.index("-cert") + 1]).read_bytes(),
                    Path(arguments[arguments.index("-issuer") + 1]).read_bytes(),
                )
            )
            return 0, ANSWERS[GOOD]

        chains.revocation(PERSON, CA, GOOD, run)
        arguments, certificate, issuer = asked[0]
        self.assertEqual(certificate, pem(PERSON).encode())
        self.assertEqual(issuer, pem(CA).encode())
        self.assertEqual(arguments[0], "ocsp")
        self.assertEqual(arguments[arguments.index("-url") + 1], GOOD)
        self.assertIn("-no_nonce", arguments)
        self.assertIn("-noverify", arguments)


class MatchTest(unittest.TestCase):
    def test_a_service_that_names_the_issuer_certificate(self) -> None:
        self.assertEqual(
            chains.list_services(ET.fromstring(PORTUGAL), CA, b"", b""),
            [
                chains.Service(
                    matched="certificate",
                    provider="DigitalSign - Certificadora Digital",
                    service="CA G1",
                    type="CA/QC",
                    status="granted",
                    since="2021-03-25T00:00:00Z",
                )
            ],
        )

    def test_a_service_that_names_the_issuers_subject_key_identifier(self) -> None:
        self.assertEqual(
            chains.list_services(ET.fromstring(PORTUGAL), b"absent", SKI, b""),
            [
                chains.Service(
                    matched="subject key identifier",
                    provider="DigitalSign - Certificadora Digital",
                    service="CA G1 remote signing",
                    type="RemoteQSigCDManagement/Q",
                    status="granted",
                    since="2026-10-29T16:00:00Z",
                )
            ],
        )

    def test_a_service_that_names_the_issuers_authority_key_identifier(self) -> None:
        self.assertEqual(
            chains.list_services(ET.fromstring(PORTUGAL), b"absent", b"", AKI),
            [
                chains.Service(
                    matched="authority key identifier",
                    provider="DigitalSign - Certificadora Digital",
                    service="ROOT",
                    type="CA/QC",
                    status="granted",
                    since="2016-06-30T22:00:00Z",
                )
            ],
        )

    def test_a_service_that_names_another_certificate(self) -> None:
        self.assertEqual(
            chains.list_services(ET.fromstring(PORTUGAL), b"absent", b"", b""), []
        )


class TerritoryTest(unittest.TestCase):
    def test_the_xml_form_is_the_address_of_a_list(self) -> None:
        self.assertEqual(
            chains.pointer_address(ET.fromstring(EUROPEAN), "PT"),
            "https://lists.example/pt.xml",
        )

    def test_a_greek_issuer_goes_to_the_list_of_el(self) -> None:
        calls: list[str] = []

        def get(url: str) -> check.Response:
            calls.append(url)
            return check.Response(404, b"Not Found")

        chains.listing(
            CA,
            chains.Details(
                subject="CN=GREEK CA,C=GR",
                issuer="CN=GREEK ROOT,C=GR",
                ca_issuers="",
                ski=SKI,
                aki=AKI,
            ),
            chains.Lists(ET.fromstring(EUROPEAN)),
            get,
        )
        self.assertEqual(calls, ["https://lists.example/el.xml"])

    def test_a_british_issuer_goes_to_the_list_of_uk(self) -> None:
        calls: list[str] = []

        def get(url: str) -> check.Response:
            calls.append(url)
            return check.Response(404, b"Not Found")

        chains.listing(
            CA,
            chains.Details(
                subject="CN=BRITISH CA,C=GB",
                issuer="CN=BRITISH ROOT,C=GB",
                ca_issuers="",
                ski=SKI,
                aki=AKI,
            ),
            chains.Lists(ET.fromstring(EUROPEAN)),
            get,
        )
        self.assertEqual(calls, ["https://lists.example/uk.xml"])

    def test_the_national_list_is_fetched_once_for_two_certificates(self) -> None:
        calls: list[str] = []

        def get(url: str) -> check.Response:
            calls.append(url)
            return check.Response(200, PORTUGAL.encode())

        lists = chains.Lists(ET.fromstring(EUROPEAN))
        details = chains.Details(
            subject="CN=CA G1,O=DigitalSign,C=PT",
            issuer="CN=ROOT,C=PT",
            ca_issuers="",
            ski=SKI,
            aki=AKI,
        )
        chains.listing(CA, details, lists, get)
        chains.listing(CA, details, lists, get)
        self.assertEqual(calls, ["https://lists.example/pt.xml"])


class RecordTest(unittest.TestCase):
    def test_the_issuer_the_signature_and_the_services_of_one_certificate(self) -> None:
        record = chains.chain(
            PERSON,
            fetch({ADDRESS: BUNDLE, "https://lists.example/pt.xml": PORTUGAL.encode()}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertEqual(
            record["issuer"],
            {
                "cn": "CA G1",
                "o": "DigitalSign",
                "c": "PT",
                "sha256": (
                    "6a72f49461a8978fe8799ae0b53dccd1623e7c1e07fc5496e8f889843fe1cba4"
                ),
                "address": ADDRESS,
            },
        )
        self.assertEqual(record["signature"], "verified")
        self.assertEqual(
            record["list"],
            {
                "territory": "PT",
                "sequence": "122",
                "issued": "2026-10-27T16:06:35Z",
                "european": {
                    "sequence": "399",
                    "issued": "2026-12-01T15:50:51Z",
                },
                "services": [
                    {
                        "matched": "certificate",
                        "provider": "DigitalSign - Certificadora Digital",
                        "service": "CA G1",
                        "type": "CA/QC",
                        "status": "granted",
                        "since": "2021-03-25T00:00:00Z",
                    },
                    {
                        "matched": "subject key identifier",
                        "provider": "DigitalSign - Certificadora Digital",
                        "service": "CA G1 remote signing",
                        "type": "RemoteQSigCDManagement/Q",
                        "status": "granted",
                        "since": "2026-10-29T16:00:00Z",
                    },
                    {
                        "matched": "authority key identifier",
                        "provider": "DigitalSign - Certificadora Digital",
                        "service": "ROOT",
                        "type": "CA/QC",
                        "status": "granted",
                        "since": "2016-06-30T22:00:00Z",
                    },
                ],
            },
        )


class CertificateRecordTest(unittest.TestCase):
    def test_the_type_and_the_period_of_an_organisations_certificate(self) -> None:
        record = chains.certificate_record(
            chains.Certificate(SEAL, signed=["WALLET"]),
            fetch({}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertEqual(record["type"], "organisation")
        self.assertEqual(record["from"], "2026-02-02")
        self.assertEqual(record["until"], "2027-02-02")

    def test_the_type_of_a_natural_persons_certificate(self) -> None:
        record = chains.certificate_record(
            chains.Certificate(PERSON, signed=["WALLET"]),
            fetch({}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertEqual(record["type"], "natural person")

    def test_the_lists_a_certificate_signed_and_the_lists_that_name_it(self) -> None:
        record = chains.certificate_record(
            chains.Certificate(SEAL, signed=["WALLET"], may_sign=["WALLET", "PID"]),
            fetch({}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertEqual(record["signed"], ["WALLET"])
        self.assertEqual(record["may_sign"], ["WALLET", "PID"])
        self.assertNotIn("listed", record)

    def test_the_lists_whose_entries_hold_a_certificate(self) -> None:
        record = chains.certificate_record(
            chains.Certificate(SEAL, listed=["PID"]),
            fetch({}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertEqual(record["listed"], ["PID"])
        self.assertNotIn("signed", record)
        self.assertNotIn("may_sign", record)

    def test_the_subject_of_an_entrys_certificate(self) -> None:
        record = chains.certificate_record(
            chains.Certificate(SEAL, listed=["PID"]),
            fetch({}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertEqual(record["subject"], "CN=A SEAL,O=A Provider,C=PT")

    def test_the_revocation_answer_of_an_entrys_certificate(self) -> None:
        record = chains.certificate_record(
            chains.Certificate(SEAL, listed=["PID"]),
            fetch({ADDRESS: BUNDLE}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertEqual(
            record["revocation"],
            {
                "answer": "revoked",
                "this_update": UPDATE,
                "responder_signature": "not verified",
            },
        )


class PrivacyTest(unittest.TestCase):
    def test_no_subject_of_a_listed_certificate_is_recorded(self) -> None:
        record = chains.chain(
            PERSON,
            fetch({ADDRESS: BUNDLE, "https://lists.example/pt.xml": PORTUGAL.encode()}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertEqual(record["signature"], "verified")
        self.assertNotIn("BYRON", json.dumps(record))
        self.assertNotIn("ADA", json.dumps(record))

    def test_no_subject_of_a_natural_persons_entry_certificate_is_recorded(
        self,
    ) -> None:
        record = chains.certificate_record(
            chains.Certificate(ENTRY_PERSON, listed=["PID"]),
            fetch({ADDRESS: BUNDLE}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertNotIn("subject", record)
        self.assertNotIn("BYRON", json.dumps(record))

    def test_no_subject_of_a_certificate_that_also_signed_a_list(self) -> None:
        record = chains.certificate_record(
            chains.Certificate(SEAL, signed=["WALLET"], listed=["PID"]),
            fetch({}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertNotIn("subject", record)

    def test_no_subject_of_a_certificate_a_pointer_names(self) -> None:
        record = chains.certificate_record(
            chains.Certificate(SEAL, may_sign=["WALLET"], listed=["PID"]),
            fetch({}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertNotIn("subject", record)


class StoredTest(unittest.TestCase):
    def test_the_certificate_of_each_service_of_each_entry(self) -> None:
        lote: dict[str, object] = {
            "TrustedEntitiesList": [
                {
                    "TrustedEntityServices": [
                        {
                            "ServiceInformation": {
                                "ServiceDigitalIdentity": {
                                    "X509Certificates": [{"val": listed(SEAL)}]
                                }
                            }
                        },
                        {
                            "ServiceInformation": {
                                "ServiceDigitalIdentity": {
                                    "X509Certificates": [{"val": listed(ENTRY_PERSON)}]
                                }
                            }
                        },
                    ]
                },
                {
                    "TrustedEntityServices": [
                        {
                            "ServiceInformation": {
                                "ServiceDigitalIdentity": {
                                    "X509Certificates": [{"val": listed(OTHER)}]
                                }
                            }
                        },
                        {
                            "ServiceInformation": {
                                "ServiceDigitalIdentity": {
                                    "X509Certificates": [{"val": listed(SEAL)}]
                                }
                            }
                        },
                    ]
                },
            ]
        }
        self.assertEqual(
            chains.service_certificates(lote),
            [listed(SEAL), listed(ENTRY_PERSON), listed(OTHER)],
        )

    def test_the_certificates_the_pointer_to_one_address_names(self) -> None:
        information: dict[str, object] = {
            "PointersToOtherLoTE": [
                {
                    "LoTELocation": LIST_ADDRESS,
                    "ServiceDigitalIdentities": [
                        {"X509Certificates": [{"val": listed(PERSON)}]}
                    ],
                },
                {
                    "LoTELocation": "https://trust.example/lists/pid-providers.json",
                    "ServiceDigitalIdentities": [
                        {"X509Certificates": [{"val": listed(OTHER)}]}
                    ],
                },
            ]
        }
        self.assertEqual(
            chains.pointer_certificates(information, LIST_ADDRESS), [listed(PERSON)]
        )

    def test_the_signer_the_pointer_and_the_entries_of_a_stored_file(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "archive" / "WALLET").mkdir(parents=True)
            (root / "archive" / "WALLET" / "2026-12-10T010722Z-list.json").write_bytes(
                list_file(PERSON, [PERSON, SEAL], [SEAL, ENTRY_PERSON])
            )
            found = chains.stored_certificates(
                root, {"WALLET": {"address": f"200 {LIST_ADDRESS}"}}
            )
        self.assertEqual(
            {
                key: (value.signed, value.may_sign, value.listed)
                for key, value in found.items()
            },
            {
                hashlib.sha256(PERSON).hexdigest(): (["WALLET"], ["WALLET"], []),
                hashlib.sha256(SEAL).hexdigest(): ([], ["WALLET"], ["WALLET"]),
                hashlib.sha256(ENTRY_PERSON).hexdigest(): ([], [], ["WALLET"]),
            },
        )

    def test_a_certificate_a_list_holds_twice_names_the_list_once(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "archive" / "WALLET").mkdir(parents=True)
            (root / "archive" / "WALLET" / "2026-12-10T010722Z-list.json").write_bytes(
                list_file(PERSON, [SEAL, SEAL], [SEAL, SEAL])
            )
            found = chains.stored_certificates(
                root, {"WALLET": {"address": f"200 {LIST_ADDRESS}"}}
            )
        certificate = found[hashlib.sha256(SEAL).hexdigest()]
        self.assertEqual(certificate.may_sign, ["WALLET"])
        self.assertEqual(certificate.listed, ["WALLET"])

    def test_the_bytes_of_a_stored_certificate(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "archive" / "PID").mkdir(parents=True)
            (root / "archive" / "PID" / "2026-12-10T010722Z-list.json").write_bytes(
                list_file(PERSON, [], [SEAL])
            )
            found = chains.stored_certificates(root, {})
        self.assertEqual(found[hashlib.sha256(SEAL).hexdigest()].der, SEAL)


class ReasonTest(unittest.TestCase):
    def test_a_certificate_without_a_ca_issuers_address(self) -> None:
        self.assertEqual(
            chains.chain(
                WITHOUT_ADDRESS,
                fetch({}),
                openssl(),
                chains.Lists(ET.fromstring(EUROPEAN)),
            ),
            {
                "issuer": {"reason": "no CA Issuers address in the certificate"},
                "signature": "not attempted",
                "list": {"reason": "not attempted"},
                "revocation": {"reason": "the issuer certificate was not read"},
            },
        )

    def test_a_ca_issuers_address_that_is_not_http(self) -> None:
        record = chains.chain(
            WITH_LDAP_ADDRESS,
            fetch({}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertEqual(
            record["issuer"], {"reason": "no CA Issuers address in the certificate"}
        )

    def test_a_ca_issuers_address_that_answers_404(self) -> None:
        record = chains.chain(
            PERSON, fetch({}), openssl(), chains.Lists(ET.fromstring(EUROPEAN))
        )
        self.assertEqual(
            record["issuer"],
            {"reason": "the CA Issuers address did not answer with a certificate"},
        )

    def test_a_response_without_the_issuers_name(self) -> None:
        record = chains.chain(
            PERSON,
            fetch({ADDRESS: OTHER}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertEqual(
            record["issuer"],
            {
                "reason": "no certificate at the CA Issuers address has the issuer's name"
            },
        )

    def test_a_list_of_trusted_lists_that_answers_404(self) -> None:
        self.assertEqual(
            chains.european_list(fetch({})),
            "the EU list of trusted lists did not answer with a list",
        )

    def test_a_list_of_trusted_lists_that_is_not_xml(self) -> None:
        self.assertEqual(
            chains.european_list(fetch({chains.LOTL: b"<html>Service unavailable"})),
            "the EU list of trusted lists did not answer with a list",
        )

    def test_a_certificate_recorded_without_a_list_of_trusted_lists(self) -> None:
        lists = chains.Lists("the EU list of trusted lists did not answer with a list")
        record = chains.chain(PERSON, fetch({ADDRESS: BUNDLE}), openssl(), lists)
        self.assertEqual(
            record["list"],
            {"reason": "the EU list of trusted lists did not answer with a list"},
        )

    def test_an_issuer_of_a_country_without_a_trusted_list(self) -> None:
        self.assertEqual(
            chains.listing(
                CA,
                chains.Details(
                    subject="CN=A CA,C=XX",
                    issuer="CN=A ROOT,C=XX",
                    ca_issuers="",
                    ski=SKI,
                    aki=AKI,
                ),
                chains.Lists(ET.fromstring(EUROPEAN)),
                fetch({}),
            ),
            {"reason": "no trusted list for the issuer's country"},
        )

    def test_a_national_trusted_list_that_answers_404(self) -> None:
        self.assertEqual(
            chains.listing(
                CA,
                chains.Details(
                    subject="CN=CA G1,O=DigitalSign,C=PT",
                    issuer="CN=ROOT,C=PT",
                    ca_issuers="",
                    ski=SKI,
                    aki=AKI,
                ),
                chains.Lists(ET.fromstring(EUROPEAN)),
                fetch({}),
            ),
            {"reason": "the national trusted list did not answer with a list"},
        )

    def test_a_national_trusted_list_that_is_not_xml(self) -> None:
        self.assertEqual(
            chains.listing(
                CA,
                chains.Details(
                    subject="CN=CA G1,O=DigitalSign,C=PT",
                    issuer="CN=ROOT,C=PT",
                    ca_issuers="",
                    ski=SKI,
                    aki=AKI,
                ),
                chains.Lists(ET.fromstring(EUROPEAN)),
                fetch({"https://lists.example/pt.xml": b"<html>Service unavailable"}),
            ),
            {"reason": "the national trusted list did not answer with a list"},
        )

    def test_a_national_trusted_list_without_the_issuer(self) -> None:
        self.assertEqual(
            chains.listing(
                b"absent",
                chains.Details(
                    subject="CN=CA G1,O=DigitalSign,C=PT",
                    issuer="CN=ROOT,C=PT",
                    ca_issuers="",
                    ski=b"",
                    aki=b"",
                ),
                chains.Lists(ET.fromstring(EUROPEAN)),
                fetch({"https://lists.example/pt.xml": PORTUGAL.encode()}),
            ),
            {
                "reason": (
                    "no service of the national trusted list"
                    " names the issuer certificate"
                )
            },
        )


if __name__ == "__main__":
    unittest.main()
