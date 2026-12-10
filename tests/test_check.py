import base64
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import check

HASH = "a" * 64
PRODUCTION_API = "https://eidas.ec.europa.eu/efda/api/v2"
ACCEPTANCE_API = "https://acceptance.eidas.ec.europa.eu/efda/api/v2"
ADDRESS = "https://trust.example/lists/wrprc-providers.json"
OTHER_ADDRESS = "https://trust.example/lists/pid-providers.json"
CERTIFICATE_A = "f45ad729da07698c45b72dae8273a9e105585830214e978d6614f56ac93ca1b6"
CERTIFICATE_B = "684de513bbf4d61010bc032d000a21c303ab0a6baedd281747634fa4d3457e8b"
CERTIFICATE_C = "20c84cbf4cc2b981d6a705b441a65261da6ad20f643b3d2d70143fd5db732edf"
SIGNED_AT = 1796824892
SIGNED = "2026-12-09T14:01:32Z"
EARLIER_AT = 1796824839
EARLIER = "2026-12-09T14:00:39Z"


def encoded(value: object) -> bytes:
    """One JWS segment: the value as JSON in unpadded base64url."""
    return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=")


def pointer(address: str, certificates: list[bytes]) -> dict[str, object]:
    """A pointer to one address naming the given certificates."""
    return {
        "LoTELocation": address,
        "ServiceDigitalIdentities": [
            {
                "X509Certificates": [
                    {"val": base64.b64encode(value).decode()} for value in certificates
                ]
            }
        ],
    }


def entity(
    country: str, name: str, uri: str = "https://example.test"
) -> dict[str, object]:
    """One trusted entity with the given country, name and information address."""
    return {
        "TrustedEntityInformation": {
            "TEName": [{"lang": "en", "value": name}],
            "TEAddress": {"TEPostalAddress": [{"lang": "en", "Country": country}]},
            "TEInformationURI": uri,
        }
    }


def list_file(
    certificate: bytes = b"cert-a",
    iat: int = SIGNED_AT,
    sequence: int = 1,
    issued: str = "2026-12-07T11:08:12Z",
    next_update: str = "2027-06-02T11:08:12Z",
    pointers: list[dict[str, object]] | None = None,
    entities: list[dict[str, object]] | None = None,
) -> bytes:
    """A list file body with the given header and payload values."""
    header = {"x5c": [base64.b64encode(certificate).decode()], "iat": iat}
    information: dict[str, object] = {
        "LoTESequenceNumber": sequence,
        "ListIssueDateTime": issued,
        "NextUpdate": next_update,
    }
    if pointers is not None:
        information["PointersToOtherLoTE"] = pointers
    payload: dict[str, object] = {"ListAndSchemeInformation": information}
    if entities is not None:
        payload["TrustedEntitiesList"] = entities
    return b".".join([encoded(header), encoded({"LoTE": payload}), b"signature"])


class CompareTest(unittest.TestCase):
    def test_unchanged(self) -> None:
        state = {
            "PID": {
                "published": "200 false",
                "address": "200 https://trust.example/pid.json",
                "list": "403",
            }
        }
        outcome = check.compare(state, state, "2026-11-23")
        self.assertEqual(outcome.reports, {})
        self.assertEqual(outcome.state, state)
        self.assertEqual(outcome.summary, "2026-11-23: unchanged")

    def test_first_sight(self) -> None:
        observed = {
            "PID": {
                "published": "200 false",
                "address": "200 https://trust.example/pid.json",
                "list": "403",
            }
        }
        outcome = check.compare(None, observed, "2026-11-23")
        self.assertEqual(list(outcome.reports), ["PID"])
        self.assertEqual(
            outcome.reports["PID"],
            "PID: first seen\n\n"
            "- published: `200 false`\n"
            "- address: `200 https://trust.example/pid.json`\n"
            "- list: `403`\n",
        )
        self.assertEqual(outcome.summary, "2026-11-23: PID changed")

    def test_published_false_to_true(self) -> None:
        previous = {
            "MDL": {"published": "200 false", "address": "200 u", "list": "403"}
        }
        observed = {"MDL": {"published": "200 true", "address": "200 u", "list": "403"}}
        outcome = check.compare(previous, observed, "2026-11-23")
        self.assertEqual(
            outcome.reports["MDL"],
            "MDL: changed\n\n- published: was `200 false`, now `200 true`\n",
        )
        self.assertEqual(outcome.state, observed)
        self.assertEqual(outcome.summary, "2026-11-23: MDL changed")

    def test_list_403_to_200(self) -> None:
        previous = {"PID": {"published": "200 true", "address": "200 u", "list": "403"}}
        observed = {
            "PID": {
                "published": "200 true",
                "address": "200 u",
                "list": f"200 48658 {HASH}",
            }
        }
        outcome = check.compare(previous, observed, "2026-11-23")
        self.assertEqual(
            outcome.reports["PID"],
            f"PID: changed\n\n- list: was `403`, now `200 48658 {HASH}`\n",
        )

    def test_address_changed(self) -> None:
        previous = {
            "WRPAC": {"published": "200 false", "address": "200 u1", "list": "403"}
        }
        observed = {
            "WRPAC": {"published": "200 false", "address": "200 u2", "list": "403"}
        }
        outcome = check.compare(previous, observed, "2026-11-23")
        self.assertEqual(
            outcome.reports["WRPAC"],
            "WRPAC: changed\n\n- address: was `200 u1`, now `200 u2`\n",
        )

    def test_error_appears(self) -> None:
        previous = {
            "WALLET": {"published": "200 false", "address": "200 u", "list": "403"}
        }
        observed = {
            "WALLET": {"published": "timeout", "address": "200 u", "list": "403"}
        }
        outcome = check.compare(previous, observed, "2026-11-23")
        self.assertEqual(
            outcome.reports["WALLET"],
            "WALLET: changed\n\n- published: was `200 false`, now `timeout`\n",
        )
        self.assertEqual(outcome.state, observed)

    def test_error_clears(self) -> None:
        previous = {
            "WALLET": {"published": "HTTP 503", "address": "200 u", "list": "403"}
        }
        observed = {
            "WALLET": {"published": "200 false", "address": "200 u", "list": "403"}
        }
        outcome = check.compare(previous, observed, "2026-11-23")
        self.assertEqual(
            outcome.reports["WALLET"],
            "WALLET: changed\n\n- published: was `HTTP 503`, now `200 false`\n",
        )

    def test_summary_names_every_changed_list_in_order(self) -> None:
        previous = {
            "PID": {"published": "200 false", "address": "200 u", "list": "403"},
            "MDL": {"published": "200 false", "address": "200 u", "list": "403"},
            "WRPAC": {"published": "200 false", "address": "200 u", "list": "403"},
        }
        observed = {
            "PID": {"published": "200 true", "address": "200 u", "list": "403"},
            "WRPAC": {"published": "200 false", "address": "200 u", "list": "403"},
            "MDL": {"published": "200 true", "address": "200 u", "list": "403"},
        }
        outcome = check.compare(previous, observed, "2026-11-23")
        self.assertEqual(outcome.summary, "2026-11-23: PID changed, MDL changed")

    def test_file_lines_follow_the_recorded_values(self) -> None:
        previous = {"PID": {"published": "200 true", "address": "200 u", "list": "403"}}
        observed = {
            "PID": {
                "published": "200 true",
                "address": "200 u",
                "list": f"200 2 {HASH}",
            }
        }
        outcome = check.compare(
            previous,
            observed,
            "2026-11-23",
            {"PID": ["- sequence: was `1`, now `2`", "- payload: unchanged"]},
        )
        self.assertEqual(
            outcome.reports["PID"],
            f"PID: changed\n\n- list: was `403`, now `200 2 {HASH}`\n"
            "- sequence: was `1`, now `2`\n"
            "- payload: unchanged\n",
        )


class RetryTest(unittest.TestCase):
    def test_gives_up_after_three_attempts(self) -> None:
        calls: list[str] = []
        pauses: list[float] = []

        def fetch(url: str) -> check.Response:
            calls.append(url)
            raise TimeoutError

        result = check.fetch_with_retry(
            fetch, "https://example.invalid/x", pauses.append
        )
        self.assertEqual(result, "timeout")
        self.assertEqual(calls, ["https://example.invalid/x"] * 3)
        self.assertEqual(len(pauses), 2)

    def test_server_error_is_the_failure_value(self) -> None:
        calls: list[str] = []

        def fetch(url: str) -> check.Response:
            calls.append(url)
            return check.Response(503, b"")

        result = check.fetch_with_retry(
            fetch, "https://example.invalid/x", lambda s: None
        )
        self.assertEqual(result, "HTTP 503")
        self.assertEqual(len(calls), 3)


class ObserveTest(unittest.TestCase):
    def test_list_file_is_returned_on_200(self) -> None:
        def fetch(url: str) -> check.Response:
            if url.endswith("/checkIfListIsPublished/PID"):
                return check.Response(200, b"true")
            if url.endswith("/hyperlink/CODE"):
                return check.Response(200, b'{"url": "https://trust.example/pid.json"}')
            return check.Response(200, b"{}", (("Etag", '"7"'),))

        values, file = check.observe_list(
            PRODUCTION_API, "PID", "CODE", fetch, lambda s: None
        )
        self.assertEqual(
            values["list"],
            "200 2 44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
        )
        self.assertEqual(
            file,
            check.ListFile("https://trust.example/pid.json", b"{}", (("Etag", '"7"'),)),
        )

    def test_no_list_file_on_403(self) -> None:
        def fetch(url: str) -> check.Response:
            if url.endswith("/checkIfListIsPublished/PID"):
                return check.Response(200, b"false")
            if url.endswith("/hyperlink/CODE"):
                return check.Response(200, b'{"url": "https://trust.example/pid.json"}')
            return check.Response(403, b"Forbidden")

        values, file = check.observe_list(
            PRODUCTION_API, "PID", "CODE", fetch, lambda s: None
        )
        self.assertEqual(values["list"], "403")
        self.assertIsNone(file)

    def test_the_acceptance_api_is_asked_about_the_wrprc_list(self) -> None:
        calls: list[str] = []
        list_type, code = check.LISTS["WRPRC"]

        def fetch(url: str) -> check.Response:
            calls.append(url)
            return check.Response(403, b"Forbidden")

        check.observe_list(ACCEPTANCE_API, list_type, code, fetch, lambda s: None)
        self.assertEqual(
            calls,
            [
                (
                    "https://acceptance.eidas.ec.europa.eu/efda/api/v2"
                    "/wallet/lists-of-trusted-entities/checkIfListIsPublished/WRPRC"
                ),
                (
                    "https://acceptance.eidas.ec.europa.eu/efda/api/v2"
                    "/hyperlink/WALLET_WRPRC_PROVIDERS_LIST_URL"
                ),
            ],
        )

    def test_every_list_is_asked_of_the_environments_api(self) -> None:
        calls: list[str] = []

        def fetch(url: str) -> check.Response:
            calls.append(url)
            return check.Response(403, b"Forbidden")

        state, _ = check.observe(ACCEPTANCE_API, fetch, lambda s: None)
        self.assertEqual(
            list(state),
            [
                "WALLET",
                "PID",
                "WRPAC",
                "WRPRC",
                "PUB_EAA",
                "MDL",
                "REGISTRARS_REGISTERS",
            ],
        )
        self.assertEqual([url for url in calls if ACCEPTANCE_API not in url], [])


class EnvironmentTest(unittest.TestCase):
    def test_the_api_base_of_each_environment(self) -> None:
        self.assertEqual(
            check.ENVIRONMENTS,
            {
                "production": "https://eidas.ec.europa.eu/efda/api/v2",
                "acceptance": "https://acceptance.eidas.ec.europa.eu/efda/api/v2",
            },
        )

    def test_the_seven_lists_both_environments_are_asked_about(self) -> None:
        self.assertEqual(
            check.LISTS,
            {
                "WALLET": ("WALLET", "WALLET_WALLET_PROVIDERS_LIST_URL"),
                "PID": ("PID", "WALLET_PID_PROVIDERS_LIST_URL"),
                "WRPAC": ("WRPAC", "WALLET_WRPAC_PROVIDERS_LIST_URL"),
                "WRPRC": ("WRPRC", "WALLET_WRPRC_PROVIDERS_LIST_URL"),
                "PUB_EAA": ("PUB_EAA", "WALLET_PUB_EAA_PROVIDERS_LIST_URL"),
                "MDL": ("MDL", "WALLET_MDL_PROVIDERS_LIST_URL"),
                "REGISTRARS_REGISTERS": (
                    "REGISTRARS_REGISTERS",
                    "WALLET_REGISTRARS_REGISTERS_LIST_URL",
                ),
            },
        )

    def test_each_environment_name_is_an_argument(self) -> None:
        self.assertEqual(check.chosen(["production"]), "production")
        self.assertEqual(check.chosen(["acceptance"]), "acceptance")


class UsageTest(unittest.TestCase):
    def test_a_missing_environment(self) -> None:
        printed = io.StringIO()
        with contextlib.redirect_stderr(printed):
            self.assertEqual(check.main([]), 2)
        self.assertEqual(
            printed.getvalue(), "Usage: python3 check.py production|acceptance\n"
        )

    def test_an_argument_that_is_not_an_environment(self) -> None:
        printed = io.StringIO()
        with contextlib.redirect_stderr(printed):
            self.assertEqual(check.main(["staging"]), 2)
        self.assertEqual(
            printed.getvalue(), "Usage: python3 check.py production|acceptance\n"
        )


class ArchiveTest(unittest.TestCase):
    def test_first_200_is_new(self) -> None:
        previous = {"PID": {"published": "200 true", "address": "200 u", "list": "403"}}
        observed = {
            "PID": {
                "published": "200 true",
                "address": "200 u",
                "list": f"200 2 {HASH}",
            }
        }
        files = {"PID": check.ListFile("https://trust.example/pid.json", b"{}")}
        self.assertEqual(check.new_files(previous, observed, files), files)

    def test_same_hash_is_not_new(self) -> None:
        state = {
            "PID": {
                "published": "200 true",
                "address": "200 u",
                "list": f"200 2 {HASH}",
            }
        }
        files = {"PID": check.ListFile("https://trust.example/pid.json", b"{}")}
        self.assertEqual(check.new_files(state, state, files), {})

    def test_other_hash_is_new(self) -> None:
        previous = {
            "PID": {
                "published": "200 true",
                "address": "200 u",
                "list": f"200 2 {HASH}",
            }
        }
        observed = {
            "PID": {
                "published": "200 true",
                "address": "200 u",
                "list": "200 3 " + "b" * 64,
            }
        }
        files = {"PID": check.ListFile("https://trust.example/pid.json", b"{ }")}
        self.assertEqual(check.new_files(previous, observed, files), files)

    def test_no_previous_state_is_new(self) -> None:
        observed = {
            "PID": {
                "published": "200 true",
                "address": "200 u",
                "list": f"200 2 {HASH}",
            }
        }
        files = {"PID": check.ListFile("https://trust.example/pid.json", b"{}")}
        self.assertEqual(check.new_files(None, observed, files), files)

    def test_path_has_environment_list_name_time_and_file_name(self) -> None:
        self.assertEqual(
            check.archive_path(
                "production",
                "PID",
                "https://trust.example/lists/eudiw/pid-providers.json",
                "2026-12-06T135653Z",
            ),
            "production/archive/PID/2026-12-06T135653Z-pid-providers.json",
        )

    def test_path_for_an_address_without_a_file_name(self) -> None:
        self.assertEqual(
            check.archive_path(
                "production", "PID", "https://trust.example/", "2026-12-06T135653Z"
            ),
            "production/archive/PID/2026-12-06T135653Z-list",
        )

    def test_the_path_of_the_other_environment_is_under_its_own_directory(self) -> None:
        self.assertEqual(
            check.archive_path(
                "acceptance",
                "WRPRC",
                "https://acceptance.trust.example/lists/eudiw/wrprc-providers.json",
                "2026-12-10T032626Z",
            ),
            "acceptance/archive/WRPRC/2026-12-10T032626Z-wrprc-providers.json",
        )


class HeadersTest(unittest.TestCase):
    def test_one_line_per_header_in_the_order_received(self) -> None:
        headers = (
            ("Content-Type", "application/json"),
            ("Last-Modified", "Tue, 09 Dec 2026 14:01:32 GMT"),
            ("Etag", '"3f6a"'),
        )
        self.assertEqual(
            check.headers_text(headers),
            "Content-Type: application/json\n"
            "Last-Modified: Tue, 09 Dec 2026 14:01:32 GMT\n"
            'Etag: "3f6a"\n',
        )

    def test_no_header_is_an_empty_file(self) -> None:
        self.assertEqual(check.headers_text(()), "")


class PreviousFileTest(unittest.TestCase):
    def test_the_newest_file_name_is_the_previous_file(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            (directory / "2026-12-06T135653Z-wrprc-providers.json").write_bytes(b"old")
            (directory / "2026-12-10T010722Z-wrprc-providers.json").write_bytes(b"new")
            self.assertEqual(check.previous_body(directory), b"new")

    def test_a_headers_file_is_not_the_previous_file(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            (directory / "2026-12-06T135653Z-wrprc-providers.json").write_bytes(b"old")
            (directory / "2026-12-10T010722Z-wrprc-providers.json.headers").write_text(
                'Etag: "7"\n'
            )
            self.assertEqual(check.previous_body(directory), b"old")

    def test_an_empty_directory_has_no_previous_file(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            self.assertIsNone(check.previous_body(Path(name)))

    def test_a_directory_that_does_not_exist_has_no_previous_file(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            self.assertIsNone(check.previous_body(Path(name) / "WRPRC"))


class FirstFileTest(unittest.TestCase):
    def test_every_value_of_the_file(self) -> None:
        self.assertEqual(
            check.contents_lines(list_file(sequence=4), None, ADDRESS),
            [
                "- sequence: `4`",
                "- issued: `2026-12-07T11:08:12Z`",
                "- next update: `2027-06-02T11:08:12Z`",
                f"- signed: `{SIGNED}`",
                f"- signing certificate: `{CERTIFICATE_A}`",
            ],
        )

    def test_one_line_per_entity(self) -> None:
        body = list_file(
            entities=[entity("DE", "Bundesdruckerei GmbH"), entity("FI", "DVV")]
        )
        self.assertEqual(
            check.contents_lines(body, None, ADDRESS)[5:],
            ["- entity: `DE Bundesdruckerei GmbH`", "- entity: `FI DVV`"],
        )

    def test_a_file_without_entities_states_no_entity(self) -> None:
        self.assertEqual(len(check.contents_lines(list_file(), None, ADDRESS)), 5)

    def test_a_file_with_an_empty_entity_list_states_no_entity(self) -> None:
        lines = check.contents_lines(list_file(entities=[]), None, ADDRESS)
        self.assertEqual(len(lines), 5)

    def test_a_previous_file_that_is_not_a_list_is_no_previous_file(self) -> None:
        lines = check.contents_lines(
            list_file(), b"<Error>Access Denied</Error>", ADDRESS
        )
        self.assertEqual(lines[0], "- sequence: `1`")
        self.assertEqual(len(lines), 5)


class NotAListTest(unittest.TestCase):
    def test_a_body_that_is_not_a_jws(self) -> None:
        self.assertEqual(
            check.contents_lines(b"<Error>Access Denied</Error>", None, ADDRESS),
            ["- file: not a list of trusted entities"],
        )

    def test_a_payload_without_a_lote(self) -> None:
        body = b".".join(
            [encoded({"alg": "RS512"}), encoded({"keys": []}), b"signature"]
        )
        self.assertEqual(
            check.contents_lines(body, None, ADDRESS),
            ["- file: not a list of trusted entities"],
        )

    def test_a_segment_that_is_not_json(self) -> None:
        body = b".".join([encoded({"alg": "RS512"}), b"bm90IGpzb24", b"signature"])
        self.assertEqual(
            check.contents_lines(body, None, ADDRESS),
            ["- file: not a list of trusted entities"],
        )


class EntityNameTest(unittest.TestCase):
    def test_the_english_value(self) -> None:
        information: dict[str, object] = {
            "TEName": [
                {"lang": "fi", "value": "Digi- ja väestötietovirasto"},
                {"lang": "en", "value": "Digital and Population Data Services Agency"},
            ]
        }
        self.assertEqual(
            check.entity_name(information),
            "Digital and Population Data Services Agency",
        )

    def test_the_first_value_when_there_is_no_english_one(self) -> None:
        information: dict[str, object] = {
            "TEName": [
                {"lang": "fi", "value": "Digi- ja väestötietovirasto"},
                {"lang": "sv", "value": "Myndigheten för digitalisering"},
            ]
        }
        self.assertEqual(check.entity_name(information), "Digi- ja väestötietovirasto")


class ChangedFileTest(unittest.TestCase):
    def test_sequence_and_times(self) -> None:
        before = list_file()
        after = list_file(
            sequence=2,
            issued="2026-12-09T11:08:12Z",
            next_update="2027-06-04T11:08:12Z",
        )
        self.assertEqual(
            check.contents_lines(after, before, ADDRESS),
            [
                "- sequence: was `1`, now `2`",
                "- issued: was `2026-12-07T11:08:12Z`, now `2026-12-09T11:08:12Z`",
                "- next update: was `2027-06-02T11:08:12Z`, now `2027-06-04T11:08:12Z`",
            ],
        )

    def test_the_signing_certificate(self) -> None:
        before = list_file(certificate=b"cert-a")
        after = list_file(certificate=b"cert-b", sequence=2)
        self.assertEqual(
            check.contents_lines(after, before, ADDRESS),
            [
                "- sequence: was `1`, now `2`",
                f"- signing certificate: was `{CERTIFICATE_A}`, now `{CERTIFICATE_B}`",
            ],
        )

    def test_a_re_signed_file_states_that_the_payload_is_unchanged(self) -> None:
        before = list_file(certificate=b"cert-a", iat=EARLIER_AT)
        after = list_file(certificate=b"cert-b", iat=SIGNED_AT)
        self.assertEqual(
            check.contents_lines(after, before, ADDRESS),
            [
                f"- signed: was `{EARLIER}`, now `{SIGNED}`",
                f"- signing certificate: was `{CERTIFICATE_A}`, now `{CERTIFICATE_B}`",
                "- payload: unchanged",
            ],
        )

    def test_a_pointer_certificate_added(self) -> None:
        before = list_file(pointers=[pointer(ADDRESS, [b"cert-a"])])
        after = list_file(pointers=[pointer(ADDRESS, [b"cert-a", b"cert-b"])])
        self.assertEqual(
            check.contents_lines(after, before, ADDRESS),
            [f"- pointer certificate added: `{CERTIFICATE_B}`"],
        )

    def test_a_pointer_certificate_removed(self) -> None:
        before = list_file(pointers=[pointer(ADDRESS, [b"cert-a", b"cert-b"])])
        after = list_file(pointers=[pointer(ADDRESS, [b"cert-a"])])
        self.assertEqual(
            check.contents_lines(after, before, ADDRESS),
            [f"- pointer certificate removed: `{CERTIFICATE_B}`"],
        )

    def test_a_pointer_to_another_address_is_not_compared(self) -> None:
        before = list_file(pointers=[pointer(OTHER_ADDRESS, [b"cert-a"])])
        after = list_file(pointers=[pointer(OTHER_ADDRESS, [b"cert-c"])])
        self.assertEqual(check.contents_lines(after, before, ADDRESS), [])

    def test_an_entity_added(self) -> None:
        before = list_file(entities=[entity("DE", "Bundesdruckerei GmbH")])
        after = list_file(
            entities=[entity("DE", "Bundesdruckerei GmbH"), entity("FI", "DVV")]
        )
        self.assertEqual(
            check.contents_lines(after, before, ADDRESS),
            ["- entity added: `FI DVV`"],
        )

    def test_an_entity_removed(self) -> None:
        before = list_file(
            entities=[entity("DE", "Bundesdruckerei GmbH"), entity("FI", "DVV")]
        )
        after = list_file(entities=[entity("DE", "Bundesdruckerei GmbH")])
        self.assertEqual(
            check.contents_lines(after, before, ADDRESS),
            ["- entity removed: `FI DVV`"],
        )

    def test_an_entity_changed(self) -> None:
        before = list_file(entities=[entity("FI", "DVV", uri="https://dvv.test/a")])
        after = list_file(entities=[entity("FI", "DVV", uri="https://dvv.test/b")])
        self.assertEqual(
            check.contents_lines(after, before, ADDRESS),
            ["- entity changed: `FI DVV`"],
        )

    def test_the_order_of_the_entities_is_no_change(self) -> None:
        before = list_file(
            entities=[entity("DE", "Bundesdruckerei GmbH"), entity("FI", "DVV")]
        )
        after = list_file(
            entities=[entity("FI", "DVV"), entity("DE", "Bundesdruckerei GmbH")]
        )
        self.assertEqual(check.contents_lines(after, before, ADDRESS), [])

    def test_one_of_two_entities_with_the_same_name_changed(self) -> None:
        before = list_file(
            entities=[
                entity("FI", "DVV", uri="https://dvv.test/a"),
                entity("FI", "DVV", uri="https://dvv.test/b"),
            ]
        )
        after = list_file(
            entities=[
                entity("FI", "DVV", uri="https://dvv.test/a"),
                entity("FI", "DVV", uri="https://dvv.test/c"),
            ]
        )
        self.assertEqual(
            check.contents_lines(after, before, ADDRESS),
            ["- entity changed: `FI DVV`"],
        )

    def test_a_second_entity_with_the_same_name_added(self) -> None:
        before = list_file(entities=[entity("FI", "DVV", uri="https://dvv.test/a")])
        after = list_file(
            entities=[
                entity("FI", "DVV", uri="https://dvv.test/a"),
                entity("FI", "DVV", uri="https://dvv.test/b"),
            ]
        )
        self.assertEqual(
            check.contents_lines(after, before, ADDRESS),
            ["- entity added: `FI DVV`"],
        )


class SigningCertificateTest(unittest.TestCase):
    def test_the_certificate_the_previous_pointer_names(self) -> None:
        before = list_file(
            certificate=b"cert-a", pointers=[pointer(ADDRESS, [b"cert-a", b"cert-b"])]
        )
        after = list_file(
            certificate=b"cert-b",
            sequence=2,
            pointers=[pointer(ADDRESS, [b"cert-a", b"cert-b"])],
        )
        self.assertEqual(
            check.contents_lines(after, before, ADDRESS),
            [
                "- sequence: was `1`, now `2`",
                f"- signing certificate: was `{CERTIFICATE_A}`, now `{CERTIFICATE_B}`",
            ],
        )

    def test_a_certificate_the_previous_pointer_does_not_name(self) -> None:
        before = list_file(
            certificate=b"cert-a", pointers=[pointer(ADDRESS, [b"cert-a"])]
        )
        after = list_file(
            certificate=b"cert-c", sequence=2, pointers=[pointer(ADDRESS, [b"cert-c"])]
        )
        self.assertEqual(
            check.contents_lines(after, before, ADDRESS),
            [
                "- sequence: was `1`, now `2`",
                f"- signing certificate: was `{CERTIFICATE_A}`, now `{CERTIFICATE_C}`",
                f"- pointer certificate added: `{CERTIFICATE_C}`",
                f"- pointer certificate removed: `{CERTIFICATE_A}`",
                (
                    "- signing certificate: absent from the certificates"
                    " the previous file names for this address"
                ),
            ],
        )

    def test_a_previous_file_without_a_pointer_to_this_address(self) -> None:
        before = list_file(certificate=b"cert-a")
        after = list_file(certificate=b"cert-c", sequence=2)
        self.assertEqual(
            check.contents_lines(after, before, ADDRESS),
            [
                "- sequence: was `1`, now `2`",
                f"- signing certificate: was `{CERTIFICATE_A}`, now `{CERTIFICATE_C}`",
            ],
        )


if __name__ == "__main__":
    unittest.main()
