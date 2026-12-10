import unittest

import page

FINGERPRINT = "e0a620fbb6747362bb933ac44169d676a553444716cf5f31605f12a22b8396b1"
ISSUER_FINGERPRINT = "27bb49d206b6dec161ebb8ea739530e90ac68498d2eea05a7ed9603d1dce0fd5"
NAMES = {"PT": "Portugal", "BE": "Belgium", "GR": "Greece"}
SERVICE = {
    "matched": "certificate",
    "provider": "DigitalSign - Certificadora Digital",
    "service": "DIGITALSIGN QUALIFIED CA G1",
    "type": "CA/QC",
    "status": "granted",
    "since": "2021-03-25T00:00:00Z",
}
EUROPEAN = {"sequence": "399", "issued": "2026-12-01T15:50:51Z"}
LISTING: dict[str, object] = {
    "territory": "PT",
    "sequence": "122",
    "issued": "2026-10-27T16:06:35Z",
    "european": EUROPEAN,
    "services": [SERVICE],
}
RECORD: dict[str, object] = {
    "issuer": {
        "cn": "DIGITALSIGN QUALIFIED CA G1",
        "o": "DigitalSign Certificadora Digital",
        "c": "PT",
        "sha256": ISSUER_FINGERPRINT,
        "address": "https://qca-g1.example/DIGITALSIGNQUALIFIEDCAG1.p7b",
    },
    "signature": "verified",
    "list": LISTING,
}
CHAINS: dict[str, object] = {
    "recorded": "2026-12-10T05:12:33Z",
    "certificates": {FINGERPRINT: RECORD},
}
CERTIFICATE = page.Certificate(
    fingerprint=FINGERPRINT,
    subject="CN=EUROPEAN COMMISSION,C=LU",
    issuer="DIGITALSIGN QUALIFIED CA G1",
    start="2026-02-02",
    end="2027-02-02",
    person=False,
)
PERSON = page.Certificate(
    fingerprint="d2064fdd70f6982dcc516b86d9d5c56aea939417c624b2e478c0b29de54f8474",
    subject="CN=A PERSON,GN=A,SN=PERSON,C=BE",
    issuer="Citizen CA",
    start="2018-03-28",
    end="2028-03-28",
    person=True,
)


class ListRowsTest(unittest.TestCase):
    def test_one_row_per_service_and_one_for_the_eu_list(self) -> None:
        self.assertEqual(
            page.list_rows(LISTING, NAMES),
            [
                ("Trusted list", "Portugal, sequence 122, issued 2026-10-27"),
                (
                    "Listed service",
                    "DIGITALSIGN QUALIFIED CA G1, CA/QC, granted since 2021-03-25",
                ),
                ("EU list of trusted lists", "sequence 399, issued 2026-12-01"),
            ],
        )

    def test_the_country_name_of_the_list_of_el(self) -> None:
        listing = dict(LISTING, territory="EL")
        self.assertEqual(
            page.list_rows(listing, NAMES)[0][1],
            "Greece, sequence 122, issued 2026-10-27",
        )

    def test_a_territory_the_base_map_does_not_name(self) -> None:
        listing = dict(LISTING, territory="ZZ")
        self.assertEqual(
            page.list_rows(listing, NAMES)[0][1],
            "ZZ, sequence 122, issued 2026-10-27",
        )

    def test_a_reason_in_place_of_a_trusted_list(self) -> None:
        self.assertEqual(
            page.list_rows(
                {"reason": "no trusted list for the issuer's country"}, NAMES
            ),
            [("Trusted list", "no trusted list for the issuer&#x27;s country")],
        )


class ChainFactsTest(unittest.TestCase):
    def test_the_issuer_row(self) -> None:
        self.assertIn(
            "<tr><th>Issuer</th><td>DIGITALSIGN QUALIFIED CA G1, "
            "DigitalSign Certificadora Digital, PT "
            f"<code>{ISSUER_FINGERPRINT}</code></td></tr>",
            page.chain_facts(RECORD, NAMES),
        )

    def test_the_address_of_the_issuer_certificate(self) -> None:
        self.assertIn(
            "<tr><th>Issuer certificate from</th>"
            '<td><a href="https://qca-g1.example/DIGITALSIGNQUALIFIEDCAG1.p7b">'
            "https://qca-g1.example/DIGITALSIGNQUALIFIEDCAG1.p7b</a></td></tr>",
            page.chain_facts(RECORD, NAMES),
        )

    def test_the_signature_row(self) -> None:
        self.assertIn(
            "<tr><th>Signature under the issuer</th><td>verified</td></tr>",
            page.chain_facts(RECORD, NAMES),
        )

    def test_a_reason_in_place_of_an_issuer(self) -> None:
        record: dict[str, object] = {
            "issuer": {"reason": "no CA Issuers address in the certificate"},
            "signature": "not attempted",
            "list": {"reason": "not attempted"},
        }
        self.assertEqual(
            page.chain_facts(record, NAMES),
            '<table class="facts">'
            "<tr><th>Issuer</th>"
            "<td>no CA Issuers address in the certificate</td></tr>"
            "<tr><th>Signature under the issuer</th><td>not attempted</td></tr>"
            "<tr><th>Trusted list</th><td>not attempted</td></tr>"
            "</table>",
        )

    def test_no_record(self) -> None:
        self.assertEqual(page.chain_facts({}, NAMES), "<p>No chain is recorded.</p>")


class CertificateDetailsTest(unittest.TestCase):
    def test_the_summary_of_one_certificate(self) -> None:
        self.assertIn(
            f'<summary><code title="{FINGERPRINT}">{FINGERPRINT[:16]}…</code> organisation · '
            "DIGITALSIGN QUALIFIED CA G1 · 2026-02-02 to 2027-02-02 · "
            "Wallet providers, PID providers</summary>",
            page.certificate_details(
                {CERTIFICATE: ["Wallet providers", "PID providers"]}, CHAINS, NAMES
            ),
        )

    def test_the_summary_of_a_natural_persons_certificate(self) -> None:
        self.assertIn(
            "natural person · Citizen CA · 2018-03-28 to 2028-03-28 · PID providers",
            page.certificate_details({PERSON: ["PID providers"]}, CHAINS, NAMES),
        )

    def test_the_chain_of_one_certificate(self) -> None:
        self.assertIn(
            "<tr><th>Signature under the issuer</th><td>verified</td></tr>",
            page.certificate_details({CERTIFICATE: ["PID providers"]}, CHAINS, NAMES),
        )

    def test_a_certificate_without_a_record(self) -> None:
        self.assertIn(
            "<p>No chain is recorded.</p>",
            page.certificate_details({PERSON: ["PID providers"]}, CHAINS, NAMES),
        )

    def test_no_recorded_chains(self) -> None:
        self.assertIn(
            "<p>No chain is recorded.</p>",
            page.certificate_details({CERTIFICATE: ["PID providers"]}, {}, NAMES),
        )

    def test_one_item_per_certificate(self) -> None:
        rendered = page.certificate_details(
            {CERTIFICATE: ["PID providers"], PERSON: ["PID providers"]}, CHAINS, NAMES
        )
        self.assertEqual(rendered.count("<details>"), 2)


class RecordedSentenceTest(unittest.TestCase):
    def test_the_time_the_chains_were_recorded(self) -> None:
        self.assertEqual(
            page.recorded_sentence(CHAINS),
            "Chains recorded 2026-12-10 05:12 UTC, with revocation and the signatures"
            " on the trusted lists outside the record.",
        )

    def test_no_sentence_without_a_recorded_time(self) -> None:
        self.assertEqual(page.recorded_sentence({}), "")


if __name__ == "__main__":
    unittest.main()
