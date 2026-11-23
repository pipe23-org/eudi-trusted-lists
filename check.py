"""Usage: python3 check.py

Records the publication state of the EUDI Wallet lists of trusted entities in
state.json and checks.jsonl, and writes reports/ when a list changed.
"""

import hashlib
import json
import socket
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

API = "https://eidas.ec.europa.eu/efda/api/v2"
USER_AGENT = "eudi-trusted-lists-check"
LISTS = {
    "WALLET": "WALLET_WALLET_PROVIDERS_LIST_URL",
    "PID": "WALLET_PID_PROVIDERS_LIST_URL",
    "WRPAC": "WALLET_WRPAC_PROVIDERS_LIST_URL",
    "PUB_EAA": "WALLET_PUB_EAA_PROVIDERS_LIST_URL",
    "MDL": "WALLET_MDL_PROVIDERS_LIST_URL",
    "REGISTRARS_REGISTERS": "WALLET_REGISTRARS_REGISTERS_LIST_URL",
}
ATTEMPTS = 3
PAUSE_SECONDS = 10
BODY_LIMIT = 40

State = dict[str, dict[str, str]]


@dataclass
class Response:
    status: int
    body: bytes


Fetch = Callable[[str], Response]


@dataclass
class Outcome:
    state: State
    reports: dict[str, str]
    summary: str


def fetch_url(url: str) -> Response:
    """Response of one GET; raises OSError or ValueError on transport failure."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return Response(response.status, response.read())
    except urllib.error.HTTPError as error:
        return Response(error.code, error.read())


def describe_failure(error: Exception) -> str:
    """Short stable name for a transport failure."""
    reason = error.reason if isinstance(error, urllib.error.URLError) else error
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return "timeout"
    return f"transport error {type(reason).__name__}"


def fetch_with_retry(
    fetch: Fetch,
    url: str,
    sleep: Callable[[float], None] = time.sleep,
) -> Response | str:
    """The response, or the failure value after three attempts at a failing request."""
    failure = ""
    for attempt in range(ATTEMPTS):
        if attempt:
            sleep(PAUSE_SECONDS)
        try:
            response = fetch(url)
        except (OSError, ValueError) as error:
            failure = describe_failure(error)
            continue
        if response.status >= 500:
            failure = f"HTTP {response.status}"
            continue
        return response
    return failure


def text(body: bytes) -> str:
    """The body as a single line of at most BODY_LIMIT characters."""
    return " ".join(body.decode("utf-8", "replace").split())[:BODY_LIMIT]


def observe_list(
    list_type: str, code: str, fetch: Fetch, sleep: Callable[[float], None] = time.sleep
) -> dict[str, str]:
    """The three recorded values of one list."""
    published = fetch_with_retry(
        fetch,
        f"{API}/wallet/lists-of-trusted-entities/checkIfListIsPublished/{list_type}",
        sleep,
    )
    if isinstance(published, str):
        published_value = published
    else:
        published_value = f"{published.status} {text(published.body)}"

    hyperlink = fetch_with_retry(fetch, f"{API}/hyperlink/{code}", sleep)
    address = ""
    if isinstance(hyperlink, str):
        address_value = hyperlink
    else:
        try:
            parsed = json.loads(hyperlink.body)
            candidate = parsed.get("url") if isinstance(parsed, dict) else None
            address = candidate if isinstance(candidate, str) else ""
            address_value = f"{hyperlink.status} {address or 'no url'}"
        except ValueError:
            address_value = f"{hyperlink.status} {text(hyperlink.body)}"

    if not address:
        list_value = "not attempted"
    else:
        body = fetch_with_retry(fetch, address, sleep)
        if isinstance(body, str):
            list_value = body
        elif body.status == 200:
            list_value = f"200 {len(body.body)} {hashlib.sha256(body.body).hexdigest()}"
        else:
            list_value = str(body.status)
    return {"published": published_value, "address": address_value, "list": list_value}


def observe(fetch: Fetch, sleep: Callable[[float], None] = time.sleep) -> State:
    """The recorded values of every list."""
    return {
        name: observe_list(name, code, fetch, sleep) for name, code in LISTS.items()
    }


def compare(previous: State | None, observed: State, date: str) -> Outcome:
    """New state, one report per changed list, and the summary line."""
    previous = previous or {}
    reports: dict[str, str] = {}
    for name, values in observed.items():
        before = previous.get(name)
        if before == values:
            continue
        if before is None:
            lines = [f"{name}: first seen", ""]
            lines += [f"- {key}: `{value}`" for key, value in values.items()]
        else:
            lines = [f"{name}: changed", ""]
            for key, value in values.items():
                if before.get(key) != value:
                    lines.append(f"- {key}: was `{before.get(key)}`, now `{value}`")
        reports[name] = "\n".join(lines) + "\n"
    if reports:
        summary = f"{date}: " + ", ".join(f"{name} changed" for name in reports)
    else:
        summary = f"{date}: unchanged"
    return Outcome(observed, reports, summary)


def main() -> int:
    root = Path(__file__).parent
    state_path = root / "state.json"
    previous = json.loads(state_path.read_text()) if state_path.exists() else None
    now = datetime.now(UTC)
    observed = observe(fetch_url)
    outcome = compare(previous, observed, now.strftime("%Y-%m-%d"))

    state_path.write_text(json.dumps(outcome.state, indent=2, sort_keys=True) + "\n")
    line = {
        "time": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "changed": bool(outcome.reports),
        "lists": outcome.state,
    }
    with (root / "checks.jsonl").open("a") as log:
        log.write(json.dumps(line, sort_keys=True) + "\n")

    reports = root / "reports"
    reports.mkdir(exist_ok=True)
    for old in reports.glob("*.md"):
        old.unlink()
    for name, body in outcome.reports.items():
        (reports / f"{name}.md").write_text(body)
    (reports / "summary.txt").write_text(outcome.summary + "\n")
    print(outcome.summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
