import base64
import contextlib
import hashlib
import io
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
ENTRY_UNMARKED = b"entry-certificate-without-a-policy-or-name-attributes"
POLICY_PERSON = b"entry-certificate-with-a-natural-person-policy"
NAMED_SEAL = b"entry-certificate-named-after-a-person"
PIVOT_SIGNER = b"certificate-that-signed-a-pivot"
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
REVOKED_AT = "Dec  1 00:00:00 2026 GMT"
LIST_ADDRESS = "https://trust.example/lists/wallet-providers.json"
PIVOT_ADDRESS = "https://lists.example/eu-lotl-pivot-282.xml"
SILENT_PIVOT_ADDRESS = "https://lists.example/eu-lotl-pivot-300.xml"
PERSON_POLICY = "0.4.0.194112.1.2"
ORGANISATION_POLICY = "0.4.0.194112.1.3"
OTHER_POLICY = "1.3.6.1.4.1.25596.4.1.1"
ANSWERS = {
    GOOD: f"certificate.pem: good\n\tThis Update: {UPDATE}\n",
    REVOKED: (
        f"certificate.pem: revoked\n\tThis Update: {UPDATE}\n"
        f"\tRevocation Time: {REVOKED_AT}\n"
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
    policies: tuple[str, ...] = (),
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
    if policies:
        lines.append("X509v3 Certificate Policies: ")
        for policy in policies:
            lines += [f"    Policy: {policy}", "      CPS: https://cps.example"]
    return "".join(f"{line}\n" for line in lines)


PRINTED = {
    PERSON: printed(
        "CN=ADA BYRON,GN=ADA,SN=BYRON,C=PT",
        "CN=CA G1,O=DigitalSign,C=PT",
        ca_issuers=ADDRESS,
        ocsp=GOOD,
        policies=(PERSON_POLICY,),
    ),
    SEAL: printed(
        "CN=A SEAL,O=A Provider,C=PT",
        "CN=CA G1,O=DigitalSign,C=PT",
        ca_issuers=ADDRESS,
        ocsp=REVOKED,
        policies=(OTHER_POLICY, ORGANISATION_POLICY),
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
    ENTRY_UNMARKED: printed(
        "CN=Ada Byron,OU=A Provider,O=A Provider,C=PT",
        "CN=CA G1,O=DigitalSign,C=PT",
    ),
    ENTRY_PERSON: printed(
        "CN=ADA BYRON,GN=ADA,SN=BYRON,C=PT",
        "CN=CA G1,O=DigitalSign,C=PT",
        ca_issuers=ADDRESS,
        ocsp=GOOD,
    ),
    POLICY_PERSON: printed(
        "CN=A SEAL,O=A Provider,C=PT",
        "CN=CA G1,O=DigitalSign,C=PT",
        ca_issuers=ADDRESS,
        ocsp=GOOD,
        policies=("0.4.0.194112.1.0",),
    ),
    NAMED_SEAL: printed(
        "CN=ADA BYRON,GN=ADA,SN=BYRON,C=PT",
        "CN=CA G1,O=DigitalSign,C=PT",
        ca_issuers=ADDRESS,
        ocsp=GOOD,
        policies=(ORGANISATION_POLICY,),
    ),
    PIVOT_SIGNER: printed(
        "CN=A SEAL,O=The Commission,C=BE",
        "CN=CA G1,O=DigitalSign,C=PT",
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
                "LoTESequenceNumber": 7,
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
                ],
            },
            "TrustedEntitiesList": [
                {
                    "TrustedEntityInformation": {
                        "TEName": [{"lang": "en", "value": "A Provider"}],
                        "TEAddress": {
                            "TEPostalAddress": [{"lang": "en", "Country": "PT"}]
                        },
                    },
                    "TrustedEntityServices": [
                        {
                            "ServiceInformation": {
                                "ServiceName": [
                                    {"lang": "en", "value": "A wallet solution"}
                                ],
                                "ServiceTypeIdentifier": (
                                    "http://uri.etsi.org/19602/SvcType/"
                                    "WalletSolution/Issuance"
                                ),
                                "ServiceDigitalIdentity": {
                                    "X509Certificates": [
                                        {"val": listed(der)} for der in held
                                    ]
                                },
                            }
                        }
                    ],
                }
            ],
        }
    }
    return b".".join([encoded(header), encoded(payload), b"signature"])


ENTRY_REFERENCE = {
    "list": "WALLET",
    "country": "PT",
    "organisation": "A Provider",
    "service": "A wallet solution",
    "service_type": "WalletSolution/Issuance",
}


EUROPEAN = f"""<?xml version="1.0"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#"
    xmlns:ns3="http://uri.etsi.org/02231/v2/additionaltypes#"
    xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <SchemeInformation>
    <TSLSequenceNumber>399</TSLSequenceNumber>
    <ListIssueDateTime>2026-12-01T15:50:51Z</ListIssueDateTime>
    <SchemeTerritory>EU</SchemeTerritory>
    <SchemeInformationURI>
      <URI xml:lang="en">{PIVOT_ADDRESS}</URI>
      <URI xml:lang="en">{SILENT_PIVOT_ADDRESS}</URI>
      <URI xml:lang="en">https://lists.example/pivot-lotl-explanation.html</URI>
      <URI xml:lang="en">https://lists.example/eu-lotl.xml</URI>
    </SchemeInformationURI>
  </SchemeInformation>
  <PointersToOtherTSL>
    <OtherTSLPointer>
      <TSLLocation>{chains.LOTL_ADDRESS}</TSLLocation>
      <ServiceDigitalIdentities>
        <ServiceDigitalIdentity>
          <DigitalId><X509Certificate>{listed(PERSON)}</X509Certificate></DigitalId>
          <DigitalId><X509Certificate>{listed(SEAL)}</X509Certificate></DigitalId>
        </ServiceDigitalIdentity>
      </ServiceDigitalIdentities>
    </OtherTSLPointer>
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
  <ds:Signature>
    <ds:KeyInfo>
      <ds:X509Data>
        <ds:X509Certificate>{listed(PERSON)}</ds:X509Certificate>
      </ds:X509Data>
    </ds:KeyInfo>
  </ds:Signature>
</TrustServiceStatusList>
"""

PIVOT = f"""<?xml version="1.0"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#"
    xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <SchemeInformation>
    <TSLSequenceNumber>282</TSLSequenceNumber>
    <ListIssueDateTime>2021-02-09T09:00:00Z</ListIssueDateTime>
    <SchemeTerritory>EU</SchemeTerritory>
  </SchemeInformation>
  <PointersToOtherTSL>
    <OtherTSLPointer>
      <TSLLocation>{chains.LOTL_ADDRESS}</TSLLocation>
      <ServiceDigitalIdentities>
        <ServiceDigitalIdentity>
          <DigitalId><X509Certificate>{listed(PERSON)}</X509Certificate></DigitalId>
          <DigitalId><X509Certificate>{listed(OTHER)}</X509Certificate></DigitalId>
        </ServiceDigitalIdentity>
      </ServiceDigitalIdentities>
    </OtherTSLPointer>
    <OtherTSLPointer>
      <TSLLocation>https://lists.example/pt.xml</TSLLocation>
      <ServiceDigitalIdentities>
        <ServiceDigitalIdentity>
          <DigitalId><X509Certificate>{listed(CA)}</X509Certificate></DigitalId>
        </ServiceDigitalIdentity>
      </ServiceDigitalIdentities>
    </OtherTSLPointer>
  </PointersToOtherTSL>
  <ds:Signature>
    <ds:KeyInfo>
      <ds:X509Data>
        <ds:X509Certificate>{listed(PIVOT_SIGNER)}</ds:X509Certificate>
      </ds:X509Data>
    </ds:KeyInfo>
  </ds:Signature>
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
                "address": GOOD,
                "responder_signature": "not verified",
            },
        )

    def test_a_revoked_answer_and_its_revocation_time(self) -> None:
        self.assertEqual(
            chains.revocation(SEAL, CA, REVOKED, openssl()),
            {
                "answer": "revoked",
                "this_update": UPDATE,
                "revoked_at": REVOKED_AT,
                "address": REVOKED,
                "responder_signature": "not verified",
            },
        )

    def test_no_revocation_time_for_an_answer_that_is_not_revoked(self) -> None:
        self.assertNotIn("revoked_at", chains.revocation(PERSON, CA, GOOD, openssl()))

    def test_an_unknown_answer(self) -> None:
        self.assertEqual(
            chains.revocation(UNKNOWN_SEAL, CA, UNKNOWN, openssl())["answer"], "unknown"
        )

    def test_a_responder_that_answers_nothing(self) -> None:
        self.assertEqual(
            chains.revocation(SILENT_SEAL, CA, SILENT, openssl()),
            {"reason": "the OCSP responder gave no answer", "address": SILENT},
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


class PolicyTest(unittest.TestCase):
    def test_the_policy_identifiers_of_a_certificate(self) -> None:
        self.assertEqual(
            chains.policy_identifiers(PRINTED[SEAL]),
            [OTHER_POLICY, ORGANISATION_POLICY],
        )

    def test_no_policy_identifier_without_the_extension(self) -> None:
        self.assertEqual(chains.policy_identifiers(PRINTED[ENTRY_PERSON]), [])

    def test_a_natural_person_policy_decides_the_type(self) -> None:
        self.assertEqual(
            chains.certificate_type([PERSON_POLICY], "CN=A SEAL,O=A Provider,C=PT"),
            ("natural person", "policy"),
        )

    def test_an_organisation_policy_decides_the_type(self) -> None:
        self.assertEqual(
            chains.certificate_type(
                [ORGANISATION_POLICY], "CN=ADA BYRON,GN=ADA,SN=BYRON,C=PT"
            ),
            ("organisation", "policy"),
        )

    def test_the_first_of_the_four_policies_decides_the_type(self) -> None:
        self.assertEqual(
            chains.certificate_type(
                [OTHER_POLICY, PERSON_POLICY, ORGANISATION_POLICY],
                "CN=A SEAL,O=A Provider,C=PT",
            ),
            ("natural person", "policy"),
        )

    def test_the_subject_decides_the_type_without_a_policy(self) -> None:
        self.assertEqual(
            chains.certificate_type([], "CN=ADA BYRON,GN=ADA,SN=BYRON,C=PT"),
            ("natural person", "subject"),
        )

    def test_the_subject_decides_the_type_under_another_policy(self) -> None:
        self.assertEqual(
            chains.certificate_type([OTHER_POLICY], "CN=A SEAL,O=A Provider,C=PT"),
            ("organisation", "subject"),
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

    def test_the_policies_and_the_type_a_policy_decided(self) -> None:
        record = chains.certificate_record(
            chains.Certificate(SEAL, signed=["WALLET"]),
            fetch({}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertEqual(record["policies"], [OTHER_POLICY, ORGANISATION_POLICY])
        self.assertEqual(record["type_from"], "policy")

    def test_the_type_a_subject_decided_without_a_policy(self) -> None:
        record = chains.certificate_record(
            chains.Certificate(ENTRY_PERSON, listed=["PID"]),
            fetch({}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertEqual(record["policies"], [])
        self.assertEqual(record["type"], "natural person")
        self.assertEqual(record["type_from"], "subject")

    def test_no_subject_of_an_entry_certificate_without_an_organisation_policy(
        self,
    ) -> None:
        record = chains.certificate_record(
            chains.Certificate(ENTRY_UNMARKED, listed=["PID"]),
            fetch({}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertEqual(record["type_from"], "subject")
        self.assertNotIn("subject", record)

    def test_the_entry_references_of_a_certificate(self) -> None:
        record = chains.certificate_record(
            chains.Certificate(SEAL, listed=["PID"], entries=[dict(ENTRY_REFERENCE)]),
            fetch({}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertEqual(record["entries"], [ENTRY_REFERENCE])

    def test_no_entries_for_a_certificate_no_entry_holds(self) -> None:
        record = chains.certificate_record(
            chains.Certificate(SEAL, signed=["WALLET"]),
            fetch({}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertNotIn("entries", record)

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

    def test_no_subject_of_an_entrys_certificate_is_recorded(self) -> None:
        record = chains.certificate_record(
            chains.Certificate(SEAL, listed=["PID"]),
            fetch({}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertNotIn("subject", record)
        self.assertNotIn("A SEAL", json.dumps(record))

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
                "revoked_at": REVOKED_AT,
                "address": REVOKED,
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

    def test_no_subject_of_an_entry_certificate_a_policy_calls_a_person(self) -> None:
        record = chains.certificate_record(
            chains.Certificate(POLICY_PERSON, listed=["PID"]),
            fetch({}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertEqual(record["type"], "natural person")
        self.assertEqual(record["type_from"], "policy")
        self.assertNotIn("subject", record)

    def test_no_subject_of_an_entry_certificate_named_after_a_person(self) -> None:
        record = chains.certificate_record(
            chains.Certificate(NAMED_SEAL, listed=["PID"]),
            fetch({}),
            openssl(),
            chains.Lists(ET.fromstring(EUROPEAN)),
        )
        self.assertEqual(record["type"], "organisation")
        self.assertEqual(record["type_from"], "policy")
        self.assertNotIn("subject", record)
        self.assertNotIn("BYRON", json.dumps(record))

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
            [value for value, _ in chains.service_certificates(lote, "PID")],
            [listed(SEAL), listed(ENTRY_PERSON), listed(OTHER), listed(SEAL)],
        )

    def test_the_entry_reference_of_each_service_certificate(self) -> None:
        lote: dict[str, object] = {
            "TrustedEntitiesList": [
                {
                    "TrustedEntityInformation": {
                        "TEName": [
                            {"lang": "pt", "value": "Um fornecedor"},
                            {"lang": "en", "value": "A Provider"},
                        ],
                        "TEAddress": {
                            "TEPostalAddress": [{"lang": "en", "Country": "PT"}]
                        },
                    },
                    "TrustedEntityServices": [
                        {
                            "ServiceInformation": {
                                "ServiceName": [
                                    {"lang": "pt", "value": "Emissao de PID"},
                                    {"lang": "en", "value": "PID issuance"},
                                ],
                                "ServiceTypeIdentifier": (
                                    "http://uri.etsi.org/19602/SvcType/PID/Issuance"
                                ),
                                "ServiceDigitalIdentity": {
                                    "X509Certificates": [{"val": listed(SEAL)}]
                                },
                            }
                        }
                    ],
                }
            ]
        }
        self.assertEqual(
            chains.service_certificates(lote, "PID"),
            [
                (
                    listed(SEAL),
                    {
                        "list": "PID",
                        "country": "PT",
                        "organisation": "A Provider",
                        "service": "PID issuance",
                        "service_type": "PID/Issuance",
                    },
                )
            ],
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
            archive = root / "production" / "archive" / "WALLET"
            archive.mkdir(parents=True)
            (archive / "2026-12-10T010722Z-list.json").write_bytes(
                list_file(PERSON, [PERSON, SEAL], [SEAL, ENTRY_PERSON])
            )
            found = chains.stored_certificates(
                root,
                "production",
                {"WALLET": {"address": f"200 {LIST_ADDRESS}"}},
                "the EU list of trusted lists did not answer with a list",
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

    def test_the_entry_reference_of_a_stored_certificate(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            archive = root / "production" / "archive" / "WALLET"
            archive.mkdir(parents=True)
            (archive / "2026-12-10T010722Z-list.json").write_bytes(
                list_file(PERSON, [], [SEAL])
            )
            found = chains.stored_certificates(
                root,
                "production",
                {"WALLET": {"address": f"200 {LIST_ADDRESS}"}},
                "the EU list of trusted lists did not answer with a list",
            )
        self.assertEqual(
            found[hashlib.sha256(SEAL).hexdigest()].entries, [ENTRY_REFERENCE]
        )

    def test_a_certificate_a_list_holds_twice_names_the_list_once(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            archive = root / "production" / "archive" / "WALLET"
            archive.mkdir(parents=True)
            (archive / "2026-12-10T010722Z-list.json").write_bytes(
                list_file(PERSON, [SEAL, SEAL], [SEAL, SEAL])
            )
            found = chains.stored_certificates(
                root,
                "production",
                {"WALLET": {"address": f"200 {LIST_ADDRESS}"}},
                "the EU list of trusted lists did not answer with a list",
            )
        certificate = found[hashlib.sha256(SEAL).hexdigest()]
        self.assertEqual(certificate.may_sign, ["WALLET"])
        self.assertEqual(certificate.listed, ["WALLET"])
        self.assertEqual(certificate.entries, [ENTRY_REFERENCE])

    def test_the_bytes_of_a_stored_certificate(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            archive = root / "production" / "archive" / "PID"
            archive.mkdir(parents=True)
            (archive / "2026-12-10T010722Z-list.json").write_bytes(
                list_file(PERSON, [], [SEAL])
            )
            found = chains.stored_certificates(
                root,
                "production",
                {},
                "the EU list of trusted lists did not answer with a list",
            )
        self.assertEqual(found[hashlib.sha256(SEAL).hexdigest()].der, SEAL)

    def test_where_each_stored_list_file_came_from(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            archive = root / "production" / "archive" / "WALLET"
            archive.mkdir(parents=True)
            body = list_file(PERSON, [], [SEAL])
            (archive / "2026-12-10T010722Z-list.json").write_bytes(body)
            found = chains.stored_lists(
                root, "production", {"WALLET": {"address": f"200 {LIST_ADDRESS}"}}
            )
        self.assertEqual(
            found,
            {
                "WALLET": {
                    "address": LIST_ADDRESS,
                    "file": "production/archive/WALLET/2026-12-10T010722Z-list.json",
                    "sequence": "7",
                    "sha256": hashlib.sha256(body).hexdigest(),
                }
            },
        )

    def test_a_stored_file_that_is_not_a_list_of_trusted_entities(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            archive = root / "production" / "archive" / "WALLET"
            archive.mkdir(parents=True)
            (archive / "2026-12-10T010722Z-list.json").write_bytes(
                b"<html>Service unavailable"
            )
            found = chains.stored_lists(root, "production", {})
        self.assertEqual(found["WALLET"]["sequence"], "")

    def test_only_the_named_environments_file_is_a_source(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            production = root / "production" / "archive" / "WRPRC"
            production.mkdir(parents=True)
            (production / "2026-12-10T010722Z-list.json").write_bytes(
                list_file(PERSON, [], [SEAL])
            )
            acceptance = root / "acceptance" / "archive" / "WRPRC"
            acceptance.mkdir(parents=True)
            body = list_file(OTHER, [], [ENTRY_PERSON])
            (acceptance / "2026-12-10T032626Z-list.json").write_bytes(body)
            found = chains.stored_lists(
                root, "acceptance", {"WRPRC": {"address": f"200 {LIST_ADDRESS}"}}
            )
        self.assertEqual(
            found,
            {
                "WRPRC": {
                    "address": LIST_ADDRESS,
                    "file": "acceptance/archive/WRPRC/2026-12-10T032626Z-list.json",
                    "sequence": "7",
                    "sha256": hashlib.sha256(body).hexdigest(),
                }
            },
        )

    def test_only_the_named_environments_certificates_are_found(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            production = root / "production" / "archive" / "WRPRC"
            production.mkdir(parents=True)
            (production / "2026-12-10T010722Z-list.json").write_bytes(
                list_file(PERSON, [], [SEAL])
            )
            acceptance = root / "acceptance" / "archive" / "WRPRC"
            acceptance.mkdir(parents=True)
            (acceptance / "2026-12-10T032626Z-list.json").write_bytes(
                list_file(OTHER, [], [ENTRY_PERSON])
            )
            found = chains.stored_certificates(
                root,
                "acceptance",
                {},
                "the EU list of trusted lists did not answer with a list",
            )
        self.assertEqual(
            list(found),
            [
                hashlib.sha256(OTHER).hexdigest(),
                hashlib.sha256(ENTRY_PERSON).hexdigest(),
            ],
        )

    def test_the_newest_stored_file_is_the_one_read(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            archive = root / "production" / "archive" / "WALLET"
            archive.mkdir(parents=True)
            (archive / "2026-12-09T010722Z-list.json").write_bytes(
                list_file(OTHER, [], [])
            )
            (archive / "2026-12-10T010722Z-list.json").write_bytes(
                list_file(PERSON, [], [])
            )
            (archive / "2026-12-10T010722Z-list.json.headers").write_text(
                "Content-Type: application/json\n"
            )
            found = chains.stored_certificates(
                root,
                "production",
                {},
                "the EU list of trusted lists did not answer with a list",
            )
        self.assertEqual(list(found), [hashlib.sha256(PERSON).hexdigest()])


class EuropeanTest(unittest.TestCase):
    def test_the_signer_and_the_certificates_the_eu_list_names(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            found = chains.stored_certificates(
                Path(name), "production", {}, ET.fromstring(EUROPEAN)
            )
        self.assertEqual(
            {key: (value.signed, value.may_sign) for key, value in found.items()},
            {
                hashlib.sha256(PERSON).hexdigest(): (["LOTL"], ["LOTL"]),
                hashlib.sha256(SEAL).hexdigest(): ([], ["LOTL"]),
            },
        )

    def test_the_eu_list_is_added_to_the_record_of_a_wallet_list_certificate(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            archive = root / "production" / "archive" / "WALLET"
            archive.mkdir(parents=True)
            (archive / "2026-12-10T010722Z-list.json").write_bytes(
                list_file(PERSON, [PERSON, SEAL], [])
            )
            found = chains.stored_certificates(
                root,
                "production",
                {"WALLET": {"address": f"200 {LIST_ADDRESS}"}},
                ET.fromstring(EUROPEAN),
            )
        certificate = found[hashlib.sha256(PERSON).hexdigest()]
        self.assertEqual(certificate.signed, ["WALLET", "LOTL"])
        self.assertEqual(certificate.may_sign, ["WALLET", "LOTL"])

    def test_the_certificate_of_one_lists_xml_signature(self) -> None:
        self.assertEqual(chains.signature_certificate(ET.fromstring(EUROPEAN)), PERSON)

    def test_a_list_whose_xml_signature_names_no_certificate(self) -> None:
        self.assertEqual(chains.signature_certificate(ET.fromstring(PORTUGAL)), b"")

    def test_the_certificates_of_the_pointer_to_one_address(self) -> None:
        self.assertEqual(
            chains.pointer_identities(ET.fromstring(PIVOT), chains.LOTL_ADDRESS),
            [PERSON, OTHER],
        )


class PivotTest(unittest.TestCase):
    def test_the_pivot_addresses_one_list_names(self) -> None:
        self.assertEqual(
            chains.pivot_addresses(ET.fromstring(EUROPEAN)),
            [PIVOT_ADDRESS, SILENT_PIVOT_ADDRESS],
        )

    def test_a_list_that_names_no_pivot(self) -> None:
        self.assertEqual(chains.pivot_addresses(ET.fromstring(PORTUGAL)), [])

    def test_the_facts_and_the_fingerprints_of_one_pivot(self) -> None:
        self.assertEqual(
            chains.pivot_record(fetch({PIVOT_ADDRESS: PIVOT.encode()}), PIVOT_ADDRESS),
            {
                "address": PIVOT_ADDRESS,
                "sequence": "282",
                "issued": "2021-02-09T09:00:00Z",
                "sha256": hashlib.sha256(PIVOT.encode()).hexdigest(),
                "signed_by": hashlib.sha256(PIVOT_SIGNER).hexdigest(),
                "may_sign": [
                    hashlib.sha256(PERSON).hexdigest(),
                    hashlib.sha256(OTHER).hexdigest(),
                ],
            },
        )

    def test_a_pivot_that_does_not_answer(self) -> None:
        self.assertEqual(
            chains.pivot_record(fetch({}), PIVOT_ADDRESS),
            {
                "address": PIVOT_ADDRESS,
                "reason": "the pivot address did not answer with a list",
            },
        )

    def test_a_pivot_that_is_not_xml(self) -> None:
        self.assertEqual(
            chains.pivot_record(
                fetch({PIVOT_ADDRESS: b"<html>Service unavailable"}), PIVOT_ADDRESS
            ),
            {
                "address": PIVOT_ADDRESS,
                "reason": "the pivot address did not answer with a list",
            },
        )

    def test_a_certificate_only_a_pivot_names_has_no_record(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            found = chains.stored_certificates(
                Path(name), "production", {}, ET.fromstring(EUROPEAN)
            )
        self.assertNotIn(hashlib.sha256(PIVOT_SIGNER).hexdigest(), found)


class SourceTest(unittest.TestCase):
    def test_where_one_trusted_list_came_from(self) -> None:
        root, source = chains.trusted_list(
            fetch({"https://lists.example/pt.xml": PORTUGAL.encode()}),
            "https://lists.example/pt.xml",
            "the national trusted list did not answer with a list",
        )
        self.assertIsInstance(root, ET.Element)
        self.assertEqual(
            source,
            chains.Source(
                territory="PT",
                address="https://lists.example/pt.xml",
                sequence="122",
                issued="2026-10-27T16:06:35Z",
                sha256=hashlib.sha256(PORTUGAL.encode()).hexdigest(),
            ),
        )

    def test_the_source_of_a_list_that_did_not_answer(self) -> None:
        root, source = chains.trusted_list(
            fetch({}),
            "https://lists.example/pt.xml",
            "the national trusted list did not answer with a list",
        )
        self.assertEqual(root, "the national trusted list did not answer with a list")
        self.assertEqual(source, chains.Source(address="https://lists.example/pt.xml"))

    def test_the_national_list_read_for_one_certificate(self) -> None:
        lists = chains.Lists(ET.fromstring(EUROPEAN))
        chains.listing(
            CA,
            chains.Details(
                subject="CN=CA G1,O=DigitalSign,C=PT",
                issuer="CN=ROOT,C=PT",
                ski=SKI,
                aki=AKI,
            ),
            lists,
            fetch({"https://lists.example/pt.xml": PORTUGAL.encode()}),
        )
        self.assertEqual(
            lists.sources["PT"].sha256, hashlib.sha256(PORTUGAL.encode()).hexdigest()
        )

    def test_a_national_list_that_did_not_answer_is_not_a_source(self) -> None:
        lists = chains.Lists(ET.fromstring(EUROPEAN))
        chains.listing(
            CA,
            chains.Details(
                subject="CN=CA G1,O=DigitalSign,C=PT",
                issuer="CN=ROOT,C=PT",
                ski=SKI,
                aki=AKI,
            ),
            lists,
            fetch({}),
        )
        self.assertEqual(lists.sources, {})

    def test_the_record_of_one_source(self) -> None:
        self.assertEqual(
            chains.source_record(
                chains.Source(
                    territory="EU",
                    address=chains.LOTL_ADDRESS,
                    sequence="399",
                    issued="2026-12-01T15:50:51Z",
                    sha256="a" * 64,
                )
            ),
            {
                "address": chains.LOTL_ADDRESS,
                "sequence": "399",
                "issued": "2026-12-01T15:50:51Z",
                "sha256": "a" * 64,
            },
        )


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
            chains.european_list(fetch({}))[0],
            "the EU list of trusted lists did not answer with a list",
        )

    def test_a_list_of_trusted_lists_that_is_not_xml(self) -> None:
        self.assertEqual(
            chains.european_list(
                fetch({chains.LOTL_ADDRESS: b"<html>Service unavailable"})
            )[0],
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


class UsageTest(unittest.TestCase):
    def test_a_missing_environment(self) -> None:
        printed = io.StringIO()
        with contextlib.redirect_stderr(printed):
            self.assertEqual(chains.main([]), 2)
        self.assertEqual(
            printed.getvalue(), "Usage: python3 chains.py production|acceptance\n"
        )

    def test_an_argument_that_is_not_an_environment(self) -> None:
        printed = io.StringIO()
        with contextlib.redirect_stderr(printed):
            self.assertEqual(chains.main(["staging"]), 2)
        self.assertEqual(
            printed.getvalue(), "Usage: python3 chains.py production|acceptance\n"
        )


if __name__ == "__main__":
    unittest.main()
