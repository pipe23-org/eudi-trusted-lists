import base64
import json
import unittest
import xml.etree.ElementTree as ET

import chains
import check

PERSON = b"certificate-of-a-natural-person"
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
    ski: bytes = b"",
    aki: bytes = b"",
) -> str:
    """What openssl prints for one certificate with the given names and extensions."""
    lines = [f"subject={subject}", f"issuer={issuer}"]
    if ca_issuers:
        lines += [
            "Authority Information Access: ",
            f"    CA Issuers - URI:{ca_issuers}",
            "    OCSP - URI:https://ocsp.example/",
        ]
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
