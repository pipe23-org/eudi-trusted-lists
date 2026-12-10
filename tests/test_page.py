import contextlib
import io
import json
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

import page

PRODUCTION = page.PAGES["production"]
ACCEPTANCE = page.PAGES["acceptance"]
TEMPLATE = Path(__file__).resolve().parents[1] / "page" / "template.html"
BUILT = datetime(2026, 12, 10, 9, 14, 31, tzinfo=UTC)
BASEMAP: dict[str, object] = {
    "width": 1000,
    "height": 1033,
    "eu27": ["PT"],
    "countries": {"PT": {"name": "Portugal", "d": "M0 0h1v1z"}},
}
LIST_ADDRESSES = {
    "production": "https://trust.example/lists/eudiw/wrprc-providers.json",
    "acceptance": "https://acceptance.trust.example/lists/eudiw/wrprc-providers.json",
}
CHECK_TIMES = {
    "production": "2026-12-10T01:07:22Z",
    "acceptance": "2026-12-10T03:26:26Z",
}
FINGERPRINT = "e0a620fbb6747362bb933ac44169d676a553444716cf5f31605f12a22b8396b1"
OTHER_FINGERPRINT = "d2064fdd70f6982dcc516b86d9d5c56aea939417c624b2e478c0b29de54f8474"
ISSUER_FINGERPRINT = "27bb49d206b6dec161ebb8ea739530e90ac68498d2eea05a7ed9603d1dce0fd5"
UPDATE = "Dec 10 05:06:40 2026 GMT"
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
REVOCATION: dict[str, object] = {
    "answer": "good",
    "this_update": UPDATE,
    "responder_signature": "not verified",
}
RECORD: dict[str, object] = {
    "type": "organisation",
    "from": "2026-02-02",
    "until": "2027-02-02",
    "subject": "CN=A PID PROVIDER,O=A Provider,C=PT",
    "listed": ["PID"],
    "issuer": {
        "cn": "DIGITALSIGN QUALIFIED CA G1",
        "o": "DigitalSign Certificadora Digital",
        "c": "PT",
        "sha256": ISSUER_FINGERPRINT,
        "address": "https://qca-g1.example/DIGITALSIGNQUALIFIEDCAG1.p7b",
    },
    "signature": "verified",
    "list": LISTING,
    "revocation": REVOCATION,
}
CHAINS: dict[str, object] = {
    "recorded": "2026-12-10T05:12:33Z",
    "certificates": {FINGERPRINT: RECORD},
}
ENTRY: dict[str, object] = {
    "anchor": "entry-1",
    "country": "PT",
    "name": "A Provider",
    "information": ["https://provider.example/", "tel:+351210000000"],
    "electronic": ["mailto:pid@provider.example"],
    "services": [
        {
            "name": "PID issuance",
            "type": "PID/Issuance",
            "status": "granted",
            "certificates": [
                {
                    "sha256": FINGERPRINT,
                    "from": "2026-02-02",
                    "until": "2027-02-02",
                    "expired": False,
                },
                {
                    "sha256": OTHER_FINGERPRINT,
                    "from": "2018-03-28",
                    "until": "2028-03-28",
                    "expired": False,
                },
            ],
        }
    ],
}
WITHOUT_ADDRESSES: dict[str, object] = {
    "anchor": "entry-2",
    "country": "BE",
    "name": "Another Provider",
    "information": [],
    "electronic": [],
    "services": [
        {
            "name": "PID issuance",
            "type": "PID/Issuance",
            "status": "granted",
            "certificates": [
                {
                    "sha256": OTHER_FINGERPRINT,
                    "from": "2018-03-28",
                    "until": "2028-03-28",
                    "expired": False,
                }
            ],
        }
    ],
}


def rendered(environment: str) -> str:
    """The page built for one environment of a repository that holds both."""
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        (root / "page").mkdir()
        (root / "page" / "template.html").write_text(
            TEMPLATE.read_text(encoding="utf-8"), encoding="utf-8"
        )
        (root / "page" / "basemap.json").write_text(json.dumps(BASEMAP))
        for each, address in LIST_ADDRESSES.items():
            (root / each).mkdir()
            (root / each / "state.json").write_text(
                json.dumps(
                    {
                        "WRPRC": {
                            "published": "200 true",
                            "address": f"200 {address}",
                            "list": "403",
                        }
                    }
                )
            )
            (root / each / "checks.jsonl").write_text(
                json.dumps({"time": CHECK_TIMES[each], "changed": False, "lists": {}})
                + "\n"
            )
        page.build(root, environment, root / "site", BUILT)
        return (root / "site" / "index.html").read_text(encoding="utf-8")


def listed(entries: list[dict[str, object]]) -> page.Listed:
    """One list with the given entries."""
    return page.Listed(
        name="PID",
        label="PID providers",
        address="https://trust.example/lists/pid-providers.json",
        status="200",
        published="200 true",
        versions=[],
        scheme="",
        contents=None,
        entries=entries,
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


class RevocationRowsTest(unittest.TestCase):
    def test_the_answer_and_the_update_time(self) -> None:
        self.assertEqual(
            page.revocation_rows(REVOCATION)[0],
            ("Revocation", f"good, this update {UPDATE}"),
        )

    def test_the_responders_own_signature(self) -> None:
        self.assertEqual(
            page.revocation_rows(REVOCATION)[1],
            ("Responder signature", "not verified"),
        )

    def test_a_reason_in_place_of_an_answer(self) -> None:
        self.assertEqual(
            page.revocation_rows({"reason": "no OCSP responder in the certificate"}),
            [("Revocation", "no OCSP responder in the certificate")],
        )


class ChainFactsTest(unittest.TestCase):
    def test_a_recorded_subject_is_not_shown(self) -> None:
        rendered = page.chain_facts(RECORD, NAMES)
        self.assertNotIn("Subject", rendered)
        self.assertNotIn("A PID PROVIDER", rendered)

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

    def test_the_revocation_row(self) -> None:
        self.assertIn(
            f"<tr><th>Revocation</th><td>good, this update {UPDATE}</td></tr>",
            page.chain_facts(RECORD, NAMES),
        )

    def test_a_reason_in_place_of_an_issuer(self) -> None:
        record: dict[str, object] = {
            "issuer": {"reason": "no CA Issuers address in the certificate"},
            "signature": "not attempted",
            "list": {"reason": "not attempted"},
            "revocation": {"reason": "the issuer certificate was not read"},
        }
        self.assertEqual(
            page.chain_facts(record, NAMES),
            '<table class="facts">'
            "<tr><th>Issuer</th>"
            "<td>no CA Issuers address in the certificate</td></tr>"
            "<tr><th>Signature under the issuer</th><td>not attempted</td></tr>"
            "<tr><th>Trusted list</th><td>not attempted</td></tr>"
            "<tr><th>Revocation</th>"
            "<td>the issuer certificate was not read</td></tr>"
            "</table>",
        )

    def test_no_record(self) -> None:
        self.assertEqual(page.chain_facts({}, NAMES), "<p>No chain is recorded.</p>")


class AddressTest(unittest.TestCase):
    def test_an_https_address_is_a_link(self) -> None:
        self.assertEqual(
            page.address_link("https://provider.example/"),
            '<a href="https://provider.example/">https://provider.example/</a>',
        )

    def test_a_mailto_address_is_a_link(self) -> None:
        self.assertEqual(
            page.address_link("mailto:pid@provider.example"),
            '<a href="mailto:pid@provider.example">mailto:pid@provider.example</a>',
        )

    def test_a_telephone_address_is_text(self) -> None:
        self.assertEqual(page.address_link("tel:+351210000000"), "tel:+351210000000")

    def test_one_row_per_information_and_electronic_address(self) -> None:
        self.assertEqual(
            [key for key, _ in page.address_rows(ENTRY)],
            ["Information address", "Information address", "Electronic address"],
        )

    def test_no_row_for_an_entry_without_addresses(self) -> None:
        self.assertEqual(page.address_rows(WITHOUT_ADDRESSES), [])


class EntriesTableTest(unittest.TestCase):
    def test_one_row_per_certificate(self) -> None:
        rendered = page.entries_table([listed([ENTRY])], NAMES, CHAINS)
        self.assertIn(
            '<tr class="cert" id="pid-entry-1-1" data-entry="pid-entry-1"', rendered
        )
        self.assertIn(
            '<tr class="cert" id="pid-entry-1-2" data-entry="pid-entry-1"', rendered
        )

    def test_each_certificate_row_is_followed_by_the_row_it_opens_to(self) -> None:
        rendered = page.entries_table([listed([ENTRY])], NAMES, CHAINS)
        self.assertEqual(rendered.count('<tr class="cert"'), 2)
        self.assertEqual(
            rendered.count(
                '</tr><tr class="drill" data-entry="pid-entry-1" data-list="PID" data-cc="PT">'
            ),
            2,
        )

    def test_an_entry_without_a_service_has_no_row(self) -> None:
        entry = dict(ENTRY, services=[])
        self.assertNotIn(
            "pid-entry-1", page.entries_table([listed([entry])], NAMES, CHAINS)
        )


class CertificateDrillTest(unittest.TestCase):
    def test_the_full_value_and_the_chain_of_a_recorded_certificate(self) -> None:
        rendered = page.certificate_drill({"sha256": FINGERPRINT}, ENTRY, CHAINS, NAMES)
        self.assertIn(
            f"<tr><th>SHA-256</th><td><code>{FINGERPRINT}</code></td></tr>", rendered
        )
        self.assertIn("<th>Signature under the issuer</th>", rendered)

    def test_a_certificate_without_a_record(self) -> None:
        rendered = page.certificate_drill({"sha256": "ab" * 32}, ENTRY, CHAINS, NAMES)
        self.assertIn("<tr><th>Chain</th><td>No chain is recorded.</td></tr>", rendered)

    def test_a_service_without_a_certificate(self) -> None:
        rendered = page.certificate_drill({}, ENTRY, CHAINS, NAMES)
        self.assertIn(
            "<tr><th>Certificate</th><td>The service has no certificate.</td></tr>",
            rendered,
        )

    def test_the_addresses_of_the_entry_are_rows_of_the_same_table(self) -> None:
        rendered = page.certificate_drill({"sha256": FINGERPRINT}, ENTRY, CHAINS, NAMES)
        self.assertEqual(rendered.count("<table"), 1)
        self.assertIn("<th>Information address</th>", rendered)


class ReferencesTest(unittest.TestCase):
    def test_each_text_is_listed_once(self) -> None:
        references = page.references(PRODUCTION)
        self.assertEqual(references.count("<li"), 4)
        self.assertIn(
            '<li id="cite-1"><a href="https://eur-lex.europa.eu/eli/', references
        )

    def test_two_lists_under_one_text_share_its_number(self) -> None:
        self.assertEqual(
            page.citation_number("WALLET", PRODUCTION),
            page.citation_number("PID", PRODUCTION),
        )

    def test_every_list_cites_a_text(self) -> None:
        for name in page.LABELS:
            self.assertIsNotNone(page.citation_number(name, PRODUCTION))

    def test_the_fourth_text_is_the_dashboard_page_of_each_environment(self) -> None:
        self.assertEqual(
            page.citations(PRODUCTION)[3],
            (
                "European Commission, eIDAS Dashboard, Mobile driving license Providers",
                (
                    "https://eidas.ec.europa.eu/efda/wallet"
                    "/lists-of-trusted-entities/mdl-providers"
                ),
            ),
        )
        self.assertEqual(
            page.citations(ACCEPTANCE)[3],
            (
                "European Commission, eIDAS Dashboard, Mobile driving license Providers",
                (
                    "https://acceptance.eidas.ec.europa.eu/efda/wallet"
                    "/lists-of-trusted-entities/mdl-providers"
                ),
            ),
        )


class AllTabTest(unittest.TestCase):
    def test_the_first_tab_is_every_list_together(self) -> None:
        self.assertTrue(
            page.tabs([listed([ENTRY])]).startswith(
                '<button role="tab" data-list="ALL" aria-selected="false">All</button>'
            )
        )

    def test_the_entries_of_two_lists_under_one_country(self) -> None:
        first, second = listed([ENTRY]), listed([ENTRY])
        second.name, second.label = "WALLET", "Wallet Providers"
        found = page.all_countries([first, second])
        self.assertEqual([entry["list"] for entry in found["PT"]], ["PID", "WALLET"])

    def test_the_list_column_of_a_certificate_row(self) -> None:
        self.assertIn(
            '<td class="col-list">PID providers</td>',
            page.entries_table([listed([ENTRY])], NAMES, CHAINS),
        )


class AcceptancePageTest(unittest.TestCase):
    def test_the_title_and_the_heading_name_the_test_lists(self) -> None:
        text = rendered("acceptance")
        self.assertIn(
            "<title>EUDI Wallet: trusted entities by country (test lists)</title>", text
        )
        self.assertIn(
            "<h1>EUDI Wallet: trusted entities by country (test lists)</h1>", text
        )

    def test_the_note_begins_with_the_sentence_about_the_test_lists(self) -> None:
        self.assertIn(
            "<strong>Note.</strong> This page shows the Commission's test lists."
            " The entries are test data and say nothing about any member state.",
            rendered("acceptance"),
        )

    def test_the_change_issue_is_the_one_labelled_for_the_test_lists(self) -> None:
        self.assertIn(
            '<a href="https://github.com/pipe23-org/eudi-trusted-lists'
            '/issues?q=label%3Alist-change-acceptance">this GitHub issue</a>',
            rendered("acceptance"),
        )

    def test_the_chains_link_is_the_file_of_the_acceptance_directory(self) -> None:
        self.assertIn(
            '<a href="https://github.com/pipe23-org/eudi-trusted-lists'
            '/blob/main/acceptance/chains.json">chains.json</a>',
            rendered("acceptance"),
        )

    def test_the_dashboard_addresses_are_on_the_acceptance_host(self) -> None:
        text = rendered("acceptance")
        self.assertIn(
            '<a href="https://acceptance.eidas.ec.europa.eu/efda/wallet">'
            "eIDAS Dashboard</a>",
            text,
        )
        self.assertIn(
            '<a href="https://acceptance.eidas.ec.europa.eu/efda/wallet'
            '/lists-of-trusted-entities/mdl-providers">',
            text,
        )


class ProductionPageTest(unittest.TestCase):
    def test_the_title_and_the_heading_name_the_lists(self) -> None:
        text = rendered("production")
        self.assertIn("<title>EUDI Wallet: trusted entities by country</title>", text)
        self.assertIn("<h1>EUDI Wallet: trusted entities by country</h1>", text)
        self.assertNotIn("(test lists)", text)

    def test_the_note_begins_with_the_sentence_about_this_site(self) -> None:
        text = rendered("production")
        self.assertIn(
            "<strong>Note.</strong> This site is independent of the"
            " European Commission,",
            text,
        )
        self.assertNotIn("This page shows the Commission's test lists.", text)

    def test_the_change_issue_is_the_one_labelled_for_the_lists(self) -> None:
        text = rendered("production")
        self.assertIn(
            '<a href="https://github.com/pipe23-org/eudi-trusted-lists/issues/1">'
            "this GitHub issue</a>",
            text,
        )
        self.assertNotIn("list-change-acceptance", text)

    def test_the_chains_link_is_the_file_of_the_production_directory(self) -> None:
        text = rendered("production")
        self.assertIn(
            '<a href="https://github.com/pipe23-org/eudi-trusted-lists'
            '/blob/main/production/chains.json">chains.json</a>',
            text,
        )
        self.assertNotIn("acceptance/chains.json", text)

    def test_the_dashboard_addresses_are_on_the_production_host(self) -> None:
        text = rendered("production")
        self.assertIn(
            '<a href="https://eidas.ec.europa.eu/efda/wallet">eIDAS Dashboard</a>', text
        )
        self.assertIn(
            '<a href="https://eidas.ec.europa.eu/efda/wallet'
            '/lists-of-trusted-entities/mdl-providers">',
            text,
        )
        self.assertNotIn("acceptance.eidas.ec.europa.eu", text)


class EnvironmentDirectoryTest(unittest.TestCase):
    def test_the_acceptance_page_names_the_acceptance_addresses(self) -> None:
        text = rendered("acceptance")
        self.assertIn(LIST_ADDRESSES["acceptance"], text)
        self.assertNotIn(LIST_ADDRESSES["production"], text)

    def test_the_production_page_names_the_production_addresses(self) -> None:
        text = rendered("production")
        self.assertIn(LIST_ADDRESSES["production"], text)
        self.assertNotIn(LIST_ADDRESSES["acceptance"], text)

    def test_the_last_check_is_the_one_the_environment_recorded(self) -> None:
        self.assertIn("Last checked: 2026-12-10 03:26 UTC", rendered("acceptance"))

    def test_a_page_built_before_the_environment_recorded_a_check(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "page").mkdir()
            (root / "page" / "template.html").write_text(
                TEMPLATE.read_text(encoding="utf-8"), encoding="utf-8"
            )
            (root / "page" / "basemap.json").write_text(json.dumps(BASEMAP))
            (root / "acceptance").mkdir()
            (root / "acceptance" / "state.json").write_text("{}")
            page.build(root, "acceptance", root / "site", BUILT)
            text = (root / "site" / "index.html").read_text(encoding="utf-8")
        self.assertIn("Last checked: never", text)


class UsageTest(unittest.TestCase):
    def test_a_missing_environment(self) -> None:
        printed = io.StringIO()
        with contextlib.redirect_stderr(printed):
            self.assertEqual(page.main([]), 2)
        self.assertEqual(
            printed.getvalue(), "Usage: python3 page.py production|acceptance [OUT]\n"
        )

    def test_an_argument_that_is_not_an_environment(self) -> None:
        printed = io.StringIO()
        with contextlib.redirect_stderr(printed):
            self.assertEqual(page.main(["staging", "site"]), 2)
        self.assertEqual(
            printed.getvalue(), "Usage: python3 page.py production|acceptance [OUT]\n"
        )


class TestPageWordingTest(unittest.TestCase):
    def test_the_test_page_calls_its_lists_test_lists(self) -> None:
        text = rendered("acceptance")
        self.assertIn("the Commission's test lists are the", text)
        self.assertIn("the test lists of trusted entities at the addresses below", text)
        self.assertIn("Changes to the test lists are logged in", text)
        self.assertIn(
            "Details of the certificates that sign the test lists are in", text
        )
        self.assertIn("Member state with a test entry</li>", text)

    def test_the_test_page_says_its_entries_are_test_data(self) -> None:
        text = rendered("acceptance")
        self.assertIn(
            "The entries are test data and say nothing about any member state.", text
        )
        self.assertIn(
            '<a href="https://pipe23.org/eudi-trusted-lists/">the main page</a>', text
        )

    def test_the_production_page_has_none_of_it(self) -> None:
        text = rendered("production")
        self.assertNotIn("test", text.split("<script")[0].split("</style>")[1])


if __name__ == "__main__":
    unittest.main()
