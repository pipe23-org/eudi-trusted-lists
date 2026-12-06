import unittest

import check

HASH = "a" * 64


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
            return check.Response(200, b"{}")

        values, file = check.observe_list("PID", "CODE", fetch, lambda s: None)
        self.assertEqual(
            values["list"],
            "200 2 44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
        )
        self.assertEqual(file, check.ListFile("https://trust.example/pid.json", b"{}"))

    def test_no_list_file_on_403(self) -> None:
        def fetch(url: str) -> check.Response:
            if url.endswith("/checkIfListIsPublished/PID"):
                return check.Response(200, b"false")
            if url.endswith("/hyperlink/CODE"):
                return check.Response(200, b'{"url": "https://trust.example/pid.json"}')
            return check.Response(403, b"Forbidden")

        values, file = check.observe_list("PID", "CODE", fetch, lambda s: None)
        self.assertEqual(values["list"], "403")
        self.assertIsNone(file)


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

    def test_path_has_list_name_time_and_file_name(self) -> None:
        self.assertEqual(
            check.archive_path(
                "PID",
                "https://trust.example/lists/eudiw/pid-providers.json",
                "2026-12-06T135653Z",
            ),
            "archive/PID/2026-12-06T135653Z-pid-providers.json",
        )

    def test_path_for_an_address_without_a_file_name(self) -> None:
        self.assertEqual(
            check.archive_path("PID", "https://trust.example/", "2026-12-06T135653Z"),
            "archive/PID/2026-12-06T135653Z-list",
        )


if __name__ == "__main__":
    unittest.main()
