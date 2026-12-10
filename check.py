"""Usage: python3 check.py

Records the publication state of the EUDI Wallet lists of trusted entities in
state.json and checks.jsonl, stores each new list file under archive/, and
writes reports/ and an entry in CHANGES.md when a list changed.
"""

import base64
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
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

API = "https://eidas.ec.europa.eu/efda/api/v2"
ACCEPTANCE_API = "https://acceptance.eidas.ec.europa.eu/efda/api/v2"
USER_AGENT = "eudi-trusted-lists-check"
LISTS = {
    "WALLET": (API, "WALLET", "WALLET_WALLET_PROVIDERS_LIST_URL"),
    "PID": (API, "PID", "WALLET_PID_PROVIDERS_LIST_URL"),
    "WRPAC": (API, "WRPAC", "WALLET_WRPAC_PROVIDERS_LIST_URL"),
    "WRPRC": (API, "WRPRC", "WALLET_WRPRC_PROVIDERS_LIST_URL"),
    "PUB_EAA": (API, "PUB_EAA", "WALLET_PUB_EAA_PROVIDERS_LIST_URL"),
    "MDL": (API, "MDL", "WALLET_MDL_PROVIDERS_LIST_URL"),
    "REGISTRARS_REGISTERS": (
        API,
        "REGISTRARS_REGISTERS",
        "WALLET_REGISTRARS_REGISTERS_LIST_URL",
    ),
    "ACCEPTANCE_WRPRC": (
        ACCEPTANCE_API,
        "WRPRC",
        "WALLET_WRPRC_PROVIDERS_LIST_URL",
    ),
}
CHANGES_HEAD = (
    "# Changes\n\nChanges the check recorded in the production lists, newest first.\n"
)
ATTEMPTS = 3
PAUSE_SECONDS = 10
BODY_LIMIT = 40

State = dict[str, dict[str, str]]


@dataclass
class Response:
    status: int
    body: bytes
    headers: tuple[tuple[str, str], ...] = ()


Fetch = Callable[[str], Response]


@dataclass
class ListFile:
    address: str
    body: bytes
    headers: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Entity:
    country: str
    name: str
    content: str


@dataclass
class Contents:
    payload: bytes
    sequence: str
    issued: str
    next_update: str
    signed: str
    certificate: str
    pointers: dict[str, list[str]]
    entities: list[Entity]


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
            return Response(
                response.status, response.read(), tuple(response.headers.items())
            )
    except urllib.error.HTTPError as error:
        return Response(error.code, error.read(), tuple(error.headers.items()))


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


def headers_text(headers: tuple[tuple[str, str], ...]) -> str:
    """One `name: value` line per response header, in the order received."""
    return "".join(f"{name}: {value}\n" for name, value in headers)


def mapping(value: object) -> dict[str, object]:
    """The value as a JSON object, empty when it is not one."""
    return value if isinstance(value, dict) else {}


def array(value: object) -> list[object]:
    """The value as a JSON array, empty when it is not one."""
    return value if isinstance(value, list) else []


def segment(part: bytes) -> bytes:
    """The bytes of one base64url JWS segment."""
    return base64.urlsafe_b64decode(part + b"=" * (-len(part) % 4))


def fingerprint(certificate: str) -> str:
    """Lowercase hex SHA-256 of the DER bytes of one base64 certificate."""
    return hashlib.sha256(base64.b64decode(certificate)).hexdigest()


def canonical(value: object) -> str:
    """The value as JSON with its object keys sorted."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


def entity_name(information: dict[str, object]) -> str:
    """The `en` value of TEName, else its first value."""
    first = ""
    for entry in array(information.get("TEName")):
        value = mapping(entry).get("value")
        if not isinstance(value, str):
            continue
        if mapping(entry).get("lang") == "en":
            return value
        first = first or value
    return first


def entity_country(information: dict[str, object]) -> str:
    """The first Country in TEPostalAddress."""
    address = mapping(information.get("TEAddress"))
    for entry in array(address.get("TEPostalAddress")):
        country = mapping(entry).get("Country")
        if isinstance(country, str):
            return country
    return ""


def read_pointers(pointers: list[object]) -> dict[str, list[str]]:
    """The certificates each pointer names, by the address it points to."""
    found: dict[str, list[str]] = {}
    for pointer in pointers:
        location = mapping(pointer).get("LoTELocation")
        if not isinstance(location, str):
            continue
        certificates = found.setdefault(location, [])
        identities = array(mapping(pointer).get("ServiceDigitalIdentities"))
        for identity in identities:
            for certificate in array(mapping(identity).get("X509Certificates")):
                value = mapping(certificate).get("val")
                if isinstance(value, str):
                    certificates.append(fingerprint(value))
    return found


def read_entities(records: list[object]) -> list[Entity]:
    """The country, the name and the content of each entity of a list file."""
    entities: list[Entity] = []
    for record in records:
        information = mapping(mapping(record).get("TrustedEntityInformation"))
        entities.append(
            Entity(
                country=entity_country(information),
                name=entity_name(information),
                content=canonical(record),
            )
        )
    return entities


def read_contents(body: bytes) -> Contents | None:
    """The values one list file states; None when it is not a JWS with a LoTE payload."""
    parts = body.strip().split(b".")
    if len(parts) != 3:
        return None
    try:
        header = mapping(json.loads(segment(parts[0])))
        payload = segment(parts[1])
        lote = mapping(mapping(json.loads(payload)).get("LoTE"))
        if not lote:
            return None
        information = mapping(lote.get("ListAndSchemeInformation"))
        chain = array(header.get("x5c"))
        signing = chain[0] if chain else None
        timestamp = header.get("iat")
        return Contents(
            payload=payload,
            sequence=str(information.get("LoTESequenceNumber", "")),
            issued=str(information.get("ListIssueDateTime", "")),
            next_update=str(information.get("NextUpdate", "")),
            signed=(
                datetime.fromtimestamp(timestamp, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
                if isinstance(timestamp, int)
                else ""
            ),
            certificate=fingerprint(signing) if isinstance(signing, str) else "",
            pointers=read_pointers(array(information.get("PointersToOtherLoTE"))),
            entities=read_entities(array(lote.get("TrustedEntitiesList"))),
        )
    except ValueError:
        return None


def entity_text(entity: Entity) -> str:
    """One entity as its country and its name."""
    return f"{entity.country} {entity.name}"


def pointer_lines(before: list[str], after: list[str]) -> list[str]:
    """The certificates added to and removed from the pointer to one address."""
    lines = [
        f"- pointer certificate added: `{certificate}`"
        for certificate in after
        if certificate not in before
    ]
    return lines + [
        f"- pointer certificate removed: `{certificate}`"
        for certificate in before
        if certificate not in after
    ]


def entity_lines(before: list[Entity], after: list[Entity]) -> list[str]:
    """The entities added, the entities removed and the entities changed."""
    unmatched = list(before)
    added: list[str] = []
    changed: list[str] = []
    for entity in after:
        if entity in unmatched:
            unmatched.remove(entity)
            continue
        key = (entity.country, entity.name)
        match = next(
            (other for other in unmatched if (other.country, other.name) == key), None
        )
        if match is None:
            added.append(f"- entity added: `{entity_text(entity)}`")
        else:
            unmatched.remove(match)
            changed.append(f"- entity changed: `{entity_text(entity)}`")
    removed = [f"- entity removed: `{entity_text(entity)}`" for entity in unmatched]
    return added + removed + changed


def contents_lines(body: bytes, previous: bytes | None, address: str) -> list[str]:
    """The report lines of one new list file, against the file stored before it."""
    contents = read_contents(body)
    if contents is None:
        return ["- file: not a list of trusted entities"]
    before = read_contents(previous) if previous is not None else None
    if before is None:
        return [
            f"- sequence: `{contents.sequence}`",
            f"- issued: `{contents.issued}`",
            f"- next update: `{contents.next_update}`",
            f"- signed: `{contents.signed}`",
            f"- signing certificate: `{contents.certificate}`",
        ] + [f"- entity: `{entity_text(entity)}`" for entity in contents.entities]
    lines = [
        f"- {key}: was `{was}`, now `{now}`"
        for key, was, now in (
            ("sequence", before.sequence, contents.sequence),
            ("issued", before.issued, contents.issued),
            ("next update", before.next_update, contents.next_update),
            ("signed", before.signed, contents.signed),
            ("signing certificate", before.certificate, contents.certificate),
        )
        if was != now
    ]
    lines += pointer_lines(
        before.pointers.get(address, []), contents.pointers.get(address, [])
    )
    lines += entity_lines(before.entities, contents.entities)
    if before.payload == contents.payload:
        lines.append("- payload: unchanged")
    named = before.pointers.get(address)
    if named is not None and contents.certificate not in named:
        lines.append(
            "- signing certificate: absent from the certificates"
            " the previous file names for this address"
        )
    return lines


def previous_body(directory: Path) -> bytes | None:
    """The body of the newest file stored for one list, by file name."""
    stored = [
        path
        for path in directory.glob("*")
        if path.is_file() and path.suffix != ".headers"
    ]
    if not stored:
        return None
    return max(stored, key=lambda path: path.name).read_bytes()


def observe_list(
    api: str,
    list_type: str,
    code: str,
    fetch: Fetch,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[dict[str, str], ListFile | None]:
    """The three recorded values of one list, and the list file on a 200."""
    published = fetch_with_retry(
        fetch,
        f"{api}/wallet/lists-of-trusted-entities/checkIfListIsPublished/{list_type}",
        sleep,
    )
    if isinstance(published, str):
        published_value = published
    else:
        published_value = f"{published.status} {text(published.body)}"

    hyperlink = fetch_with_retry(fetch, f"{api}/hyperlink/{code}", sleep)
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

    file = None
    if not address:
        list_value = "not attempted"
    else:
        body = fetch_with_retry(fetch, address, sleep)
        if isinstance(body, str):
            list_value = body
        elif body.status == 200:
            list_value = f"200 {len(body.body)} {hashlib.sha256(body.body).hexdigest()}"
            file = ListFile(address, body.body, body.headers)
        else:
            list_value = str(body.status)
    values = {
        "published": published_value,
        "address": address_value,
        "list": list_value,
    }
    return values, file


def observe(
    fetch: Fetch, sleep: Callable[[float], None] = time.sleep
) -> tuple[State, dict[str, ListFile]]:
    """The recorded values of every list, and the list file of each list that gave one."""
    state: State = {}
    files: dict[str, ListFile] = {}
    for name, (api, list_type, code) in LISTS.items():
        state[name], file = observe_list(api, list_type, code, fetch, sleep)
        if file is not None:
            files[name] = file
    return state, files


def new_files(
    previous: State | None, observed: State, files: dict[str, ListFile]
) -> dict[str, ListFile]:
    """The list files whose recorded `list` value differs from the previous run's."""
    previous = previous or {}
    return {
        name: file
        for name, file in files.items()
        if previous.get(name, {}).get("list") != observed[name]["list"]
    }


def archive_path(name: str, address: str, time: str) -> str:
    """Path of one stored list file, relative to the repository root."""
    filename = PurePosixPath(urlsplit(address).path).name or "list"
    return f"archive/{name}/{time}-{filename}"


def compare(
    previous: State | None,
    observed: State,
    date: str,
    contents: dict[str, list[str]] | None = None,
) -> Outcome:
    """New state, one report per changed list, and the summary line."""
    previous = previous or {}
    contents = contents or {}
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
        lines += contents.get(name, [])
        reports[name] = "\n".join(lines) + "\n"
    if reports:
        summary = f"{date}: " + ", ".join(f"{name} changed" for name in reports)
    else:
        summary = f"{date}: unchanged"
    return Outcome(observed, reports, summary)


def changes_text(existing: str, time: str, reports: dict[str, str]) -> str:
    """The change log with the reports of the production lists as its newest entry."""
    entries = []
    for name, report in reports.items():
        if LISTS[name][0] != API:
            continue
        title, _, lines = report.partition("\n\n")
        entries.append(f"**{title}**\n\n{lines.rstrip()}\n")
    if not entries:
        return existing
    first = existing.find("\n## ")
    head = existing if first < 0 else existing[:first]
    older = "" if first < 0 else existing[first:]
    return f"{head.rstrip()}\n\n## {time}\n\n" + "\n".join(entries) + older


def main() -> int:
    root = Path(__file__).parent
    state_path = root / "state.json"
    previous = json.loads(state_path.read_text()) if state_path.exists() else None
    now = datetime.now(UTC)
    observed, files = observe(fetch_url)
    new = new_files(previous, observed, files)
    contents = {
        name: contents_lines(
            file.body, previous_body(root / "archive" / name), file.address
        )
        for name, file in new.items()
    }
    outcome = compare(previous, observed, now.strftime("%Y-%m-%d"), contents)

    for name, file in new.items():
        path = root / archive_path(name, file.address, now.strftime("%Y-%m-%dT%H%M%SZ"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(file.body)
        path.with_name(path.name + ".headers").write_text(headers_text(file.headers))

    state_path.write_text(json.dumps(outcome.state, indent=2, sort_keys=True) + "\n")
    line = {
        "time": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "changed": bool(outcome.reports),
        "lists": outcome.state,
    }
    with (root / "checks.jsonl").open("a") as log:
        log.write(json.dumps(line, sort_keys=True) + "\n")

    changes = root / "CHANGES.md"
    changes.write_text(
        changes_text(
            changes.read_text() if changes.exists() else CHANGES_HEAD,
            now.strftime("%Y-%m-%d %H:%M UTC"),
            outcome.reports,
        )
    )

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
