"""Usage: python3 page.py [OUT]

Writes OUT/index.html (default site/index.html) from state.json, checks.jsonl
and archive/. Needs the openssl command.
"""

import base64
import hashlib
import html
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import check

LABELS = {
    "WALLET": "Wallet providers",
    "PID": "PID providers",
    "WRPAC": "WRPAC providers",
    "WRPRC": "WRPRC providers",
    "PUB_EAA": "Pub-EAA providers",
    "MDL": "mDL providers",
    "REGISTRARS_REGISTERS": "Registrars and registers",
}
DEFINITIONS = {
    "WALLET": "Organisations that provide a wallet and answer for it.",
    "PID": "Issuers of a person's official identity data.",
    "WRPAC": (
        "Certificate authorities that issue access certificates to relying parties,"
        " the parties that ask a wallet for data."
    ),
    "WRPRC": (
        "Issuers of registration certificates, which state what a relying party"
        " registered to ask for."
    ),
    "PUB_EAA": "Public bodies that issue attestations from a register they are responsible for.",
    "MDL": "Issuers of mobile driving licences.",
    "REGISTRARS_REGISTERS": (
        "The national bodies that keep the list of relying parties in a member state,"
        " and those lists."
    ),
}
MAP_CODES = {"EL": "GR", "UK": "GB"}


@dataclass(frozen=True)
class Certificate:
    fingerprint: str
    subject: str
    issuer: str
    start: str
    end: str
    person: bool


@dataclass
class Listed:
    name: str
    label: str
    address: str
    status: str
    published: str
    versions: list[Path]
    scheme: str
    contents: check.Contents | None
    signer: Certificate | None
    pointer: list[Certificate]
    entries: list[dict[str, object]]


def read_certificate(der: bytes) -> Certificate:
    """The subject, issuer and period that openssl prints for one certificate."""
    printed = subprocess.run(
        [
            "openssl",
            "x509",
            "-inform",
            "DER",
            "-noout",
            "-subject",
            "-issuer",
            "-startdate",
            "-enddate",
            "-nameopt",
            "RFC2253",
            "-dateopt",
            "iso_8601",
        ],
        input=der,
        capture_output=True,
        check=True,
    ).stdout.decode("utf-8", "replace")
    fields = dict(line.split("=", 1) for line in printed.splitlines() if "=" in line)
    subject = fields.get("subject", "")
    issuer = re.search(r"(?:^|,)CN=([^,]+)", fields.get("issuer", ""))
    return Certificate(
        fingerprint=hashlib.sha256(der).hexdigest(),
        subject=subject,
        issuer=issuer.group(1) if issuer else fields.get("issuer", ""),
        start=fields.get("notBefore", "")[:10],
        end=fields.get("notAfter", "")[:10],
        person=re.search(r"(?:^|,)(?:GN|SN)=", subject) is not None,
    )


def stored(directory: Path) -> list[Path]:
    """The list files stored for one list, oldest first."""
    return sorted(
        (
            path
            for path in directory.glob("*")
            if path.is_file() and path.suffix != ".headers"
        ),
        key=lambda path: path.name,
    )


def stored_time(path: Path) -> str:
    """The retrieval time in a stored file's name, as `YYYY-MM-DD HH:MM UTC`."""
    stamp = path.name[:18]
    return f"{stamp[:10]} {stamp[11:13]}:{stamp[13:15]} UTC"


def english(values: object) -> str:
    """The `en` value of a multilingual field, else its first value."""
    first = ""
    for entry in check.array(values):
        value = check.mapping(entry).get("value")
        if not isinstance(value, str):
            continue
        if check.mapping(entry).get("lang") == "en":
            return value
        first = first or value
    return first


def certificates(identity: object) -> list[Certificate]:
    """The certificates of one digital identity."""
    found: list[Certificate] = []
    for certificate in check.array(check.mapping(identity).get("X509Certificates")):
        value = check.mapping(certificate).get("val")
        if isinstance(value, str):
            found.append(read_certificate(base64.b64decode(value)))
    return found


def read_entries(records: list[object], built: str) -> list[dict[str, object]]:
    """The country, name and services of each entry of a list file."""
    entries: list[dict[str, object]] = []
    for record in records:
        information = check.mapping(
            check.mapping(record).get("TrustedEntityInformation")
        )
        services: list[dict[str, object]] = []
        for service in check.array(check.mapping(record).get("TrustedEntityServices")):
            details = check.mapping(check.mapping(service).get("ServiceInformation"))
            kind = str(details.get("ServiceTypeIdentifier", ""))
            status = str(details.get("ServiceStatus", ""))
            services.append(
                {
                    "name": english(details.get("ServiceName")),
                    "type": kind.split("/SvcType/")[-1],
                    "status": status.rsplit("/", 1)[-1],
                    "certificates": [
                        {
                            "from": certificate.start,
                            "until": certificate.end,
                            "expired": certificate.end < built,
                        }
                        for certificate in certificates(
                            details.get("ServiceDigitalIdentity")
                        )
                    ],
                }
            )
        entries.append(
            {
                "anchor": f"entry-{len(entries) + 1}",
                "country": check.entity_country(information),
                "name": check.entity_name(information),
                "services": services,
            }
        )
    return entries


def read_listed(name: str, root: Path, state: check.State, built: str) -> Listed:
    """What the state and the newest stored file say about one list."""
    values = state.get(name, {})
    address = values.get("address", "").partition(" ")[2]
    listed = Listed(
        name=name,
        label=LABELS[name],
        address=address,
        status=values.get("list", "not checked").split(" ")[0],
        published=values.get("published", "not checked"),
        versions=stored(root / "archive" / name),
        scheme="",
        contents=None,
        signer=None,
        pointer=[],
        entries=[],
    )
    if not listed.versions:
        return listed
    body = listed.versions[-1].read_bytes()
    listed.contents = check.read_contents(body)
    if listed.contents is None:
        return listed
    parts = body.strip().split(b".")
    header = check.mapping(json.loads(check.segment(parts[0])))
    lote = check.mapping(check.mapping(json.loads(listed.contents.payload)).get("LoTE"))
    information = check.mapping(lote.get("ListAndSchemeInformation"))
    listed.scheme = english(information.get("SchemeName"))
    chain = check.array(header.get("x5c"))
    if chain and isinstance(chain[0], str):
        listed.signer = read_certificate(base64.b64decode(chain[0]))
    for pointer in check.array(information.get("PointersToOtherLoTE")):
        if check.mapping(pointer).get("LoTELocation") != address:
            continue
        for identity in check.array(
            check.mapping(pointer).get("ServiceDigitalIdentities")
        ):
            listed.pointer += certificates(identity)
    listed.entries = read_entries(check.array(lote.get("TrustedEntitiesList")), built)
    return listed


def map_code(country: str) -> str:
    """The base map's code for a country code a list states."""
    return MAP_CODES.get(country, country)


def countries(listed: Listed) -> dict[str, list[dict[str, object]]]:
    """The entries of one list by base map country code."""
    found: dict[str, list[dict[str, object]]] = {}
    for entry in listed.entries:
        found.setdefault(map_code(str(entry["country"])), []).append(entry)
    return found


def checked_text(checked: str) -> str:
    """The time of the last check as `YYYY-MM-DD HH:MM UTC`."""
    return f"{checked[:10]} {checked[11:16]} UTC" if checked else "never"


def defs(basemap: dict[str, object]) -> str:
    """A hidden SVG that defines one path per country."""
    shapes = check.mapping(basemap["countries"])
    paths = "".join(
        f'<path id="c-{code}" d="{check.mapping(country)["d"]}"/>'
        for code, country in shapes.items()
    )
    return (
        '<svg width="0" height="0" style="position:absolute" aria-hidden="true">'
        f"<defs>{paths}</defs></svg>"
    )


def map_svg(basemap: dict[str, object], listed: set[str]) -> str:
    """The map. A country is selectable when it is an EU member state or is listed."""
    members = set(check.array(basemap["eu27"]))
    layers: dict[str, list[str]] = {"ctx": [], "eu": []}
    for code, country in check.mapping(basemap["countries"]).items():
        base = "eu" if code in members else "ctx"
        select = f' data-cc="{code}"' if code in members or code in listed else ""
        title = html.escape(str(check.mapping(country)["name"]))
        layers[base].append(
            f'<use href="#c-{code}" class="{base}" data-base="{base}"{select}>'
            f"<title>{title}</title></use>"
        )
    return (
        f'<svg class="map" viewBox="0 0 {float(str(basemap["width"])):.0f} '
        f'{float(str(basemap["height"])):.0f}" '
        'role="img" aria-label="Map of Europe, countries coloured by the selected list">'
        f"{''.join(layers['ctx'])}{''.join(layers['eu'])}"
        '<use class="outline"/></svg>'
    )


def tabs(lists: list[Listed]) -> str:
    """One tab per list."""
    return "".join(
        f'<button role="tab" data-list="{listed.name}" aria-selected="false">'
        f"{html.escape(listed.label)}</button>"
        for listed in lists
    )


def entries_table(lists: list[Listed], names: dict[str, str]) -> str:
    """One row per certificate of each service of each entry of each list."""
    rows: list[tuple[list[str], str]] = []
    for listed in lists:
        for entry in listed.entries:
            country = str(entry["country"])
            for service in check.array(entry["services"]):
                details = check.mapping(service)
                periods = check.array(details["certificates"]) or [{}]
                for period in periods:
                    certificate = check.mapping(period)
                    state = (
                        ""
                        if not certificate
                        else "expired"
                        if certificate["expired"]
                        else "valid"
                    )
                    cells = [
                        names.get(map_code(country), country),
                        str(entry["name"]),
                        str(details["name"]),
                        str(details["type"]),
                        str(details["status"]),
                        str(certificate.get("from", "")),
                        str(certificate.get("until", "")),
                        state,
                    ]
                    rows.append(
                        (
                            cells,
                            f'<tr id="{listed.name.lower()}-{entry["anchor"]}-{len(rows) + 1}" '
                            f'data-entry="{listed.name.lower()}-{entry["anchor"]}" '
                            f'data-list="{listed.name}" data-cc="{map_code(country)}">'
                            + "".join(f"<td>{html.escape(cell)}</td>" for cell in cells)
                            + "</tr>",
                        )
                    )
    headings = (
        "Country",
        "Organisation",
        "Service",
        "Service type",
        "Status",
        "Certificate from",
        "Certificate until",
        "Certificate state",
    )
    return (
        '<p id="no-entries" class="sub"></p><div class="scroll"><table id="entries"><thead><tr>'
        + "".join(f"<th>{heading}</th>" for heading in headings)
        + "</tr></thead><tbody>"
        + "".join(row for _, row in sorted(rows))
        + "</tbody></table></div>"
    )


def headers_value(path: Path, name: str) -> str:
    """The value of one response header stored beside a list file."""
    stored_headers = path.with_name(path.name + ".headers")
    if not stored_headers.exists():
        return ""
    for line in stored_headers.read_text().splitlines():
        key, _, value = line.partition(": ")
        if key.lower() == name:
            return value
    return ""


def facts(listed: Listed, checked: str) -> str:
    """The table of facts about one list."""
    rows: list[tuple[str, str]] = [
        (
            "Address",
            f'<a href="{html.escape(listed.address)}">{html.escape(listed.address)}</a>',
        )
    ]
    if listed.contents is None:
        rows.append(("Response", f"HTTP {html.escape(listed.status)}"))
    else:
        newest = listed.versions[-1]
        signer = listed.signer.subject if listed.signer else ""
        rows += [
            ("Scheme name", html.escape(listed.scheme)),
            ("Sequence number", html.escape(listed.contents.sequence)),
            ("Issued", html.escape(listed.contents.issued)),
            ("Next update", html.escape(listed.contents.next_update)),
            ("Signing time", html.escape(listed.contents.signed)),
            ("Signer", html.escape(signer)),
            ("Signature", "not verified by this site"),
            ("Entries", str(len(listed.entries))),
            ("SHA-256", hashlib.sha256(newest.read_bytes()).hexdigest()),
        ]
        modified = headers_value(newest, "last-modified")
        if modified:
            rows.append(("Last-Modified header", html.escape(modified)))
        rows += [
            ("This version first retrieved", stored_time(newest)),
            ("Versions in the archive", str(len(listed.versions))),
        ]
    rows += [
        ("Dashboard's publication check", html.escape(listed.published)),
        ("Last checked", html.escape(checked)),
    ]
    body = "".join(f"<tr><th>{key}</th><td>{value}</td></tr>" for key, value in rows)
    return (
        f'<div id="list-{listed.name.lower()}" data-list="{listed.name}">'
        f"<h3>{html.escape(listed.label)}</h3>"
        f'<table class="facts">{body}</table></div>'
    )


def list_rows(
    listing: dict[str, object], names: dict[str, str]
) -> list[tuple[str, str]]:
    """One row for the national trusted list, one per service that names the issuer, one for the EU list."""
    reason = listing.get("reason")
    if isinstance(reason, str):
        return [("Trusted list", html.escape(reason))]
    territory = str(listing.get("territory", ""))
    country = names.get(map_code(territory), territory)
    issued = str(listing.get("issued", ""))[:10]
    rows = [
        (
            "Trusted list",
            html.escape(
                f"{country}, sequence {listing.get('sequence', '')}, issued {issued}"
            ),
        )
    ]
    for service in check.array(listing.get("services")):
        details = check.mapping(service)
        above = (
            ", listed as the issuer of this issuer"
            if details.get("matched") == "authority key identifier"
            else ""
        )
        rows.append(
            (
                "Listed service",
                html.escape(
                    f"{details.get('service', '')}, {details.get('type', '')}, "
                    f"{details.get('status', '')} "
                    f"since {str(details.get('since', ''))[:10]}{above}"
                ),
            )
        )
    european = check.mapping(listing.get("european"))
    rows.append(
        (
            "EU list of trusted lists",
            html.escape(
                f"sequence {european.get('sequence', '')}, "
                f"issued {str(european.get('issued', ''))[:10]}"
            ),
        )
    )
    return rows


def chain_facts(record: dict[str, object], names: dict[str, str]) -> str:
    """The facts table of one certificate's chain, or the line stating there is none."""
    if not record:
        return "<p>No chain is recorded.</p>"
    issuer = check.mapping(record.get("issuer"))
    reason = issuer.get("reason")
    rows: list[tuple[str, str]] = []
    if isinstance(reason, str):
        rows.append(("Issuer", html.escape(reason)))
    else:
        name = ", ".join(
            str(issuer.get(key, "")) for key in ("cn", "o", "c") if issuer.get(key)
        )
        fingerprint = html.escape(str(issuer.get("sha256", "")))
        rows.append(("Issuer", f"{html.escape(name)} <code>{fingerprint}</code>"))
        address = html.escape(str(issuer.get("address", "")))
        rows.append(("Issuer certificate from", f'<a href="{address}">{address}</a>'))
    rows.append(
        ("Signature under the issuer", html.escape(str(record.get("signature", ""))))
    )
    rows += list_rows(check.mapping(record.get("list")), names)
    body = "".join(f"<tr><th>{key}</th><td>{value}</td></tr>" for key, value in rows)
    return f'<table class="facts">{body}</table>'


def certificate_details(
    found: dict[Certificate, list[str]],
    chains: dict[str, object],
    names: dict[str, str],
) -> str:
    """One details element per certificate, with the lists it belongs to and its chain."""
    recorded = check.mapping(chains.get("certificates"))
    items = []
    for certificate, labels in found.items():
        summary = (
            f'<code title="{certificate.fingerprint}">{certificate.fingerprint[:16]}…</code> '
            f"{'natural person' if certificate.person else 'organisation'} · "
            f"{html.escape(certificate.issuer)} · "
            f"{certificate.start} to {certificate.end} · "
            f"{html.escape(', '.join(labels))}"
        )
        record = check.mapping(recorded.get(certificate.fingerprint))
        items.append(
            f'<li id="cert-{certificate.fingerprint[:16]}"><details><summary>{summary}</summary>'
            f'<p class="sub">SHA-256 <code>{certificate.fingerprint}</code></p>'
            f"{chain_facts(record, names)}</details></li>"
        )
    return '<ul class="certs">' + "".join(items) + "</ul>"


def recorded_sentence(chains: dict[str, object]) -> str:
    """One sentence on when the chains were recorded and what is outside the record."""
    recorded = str(chains.get("recorded", ""))
    if not recorded:
        return ""
    return (
        f"Chains recorded {recorded[:10]} {recorded[11:16]} UTC, with revocation and the"
        " signatures on the trusted lists outside the record."
    )


def signing(
    lists: list[Listed], chains: dict[str, object], names: dict[str, str]
) -> str:
    """The certificates that signed the lists and the certificates that may sign them."""
    signers: dict[Certificate, list[str]] = {}
    allowed: dict[Certificate, list[str]] = {}
    without: list[str] = []
    for listed in lists:
        if listed.contents is None:
            continue
        if listed.signer:
            signers.setdefault(listed.signer, []).append(listed.label)
        for certificate in listed.pointer:
            allowed.setdefault(certificate, []).append(listed.label)
        if not listed.pointer:
            without.append(listed.label)
    if not signers:
        return "<p>No list file is stored.</p>"
    sentence = recorded_sentence(chains)
    parts = [f'<p class="sub">{sentence}</p>'] if sentence else []
    parts += [
        "<h3>Certificates that signed the stored files</h3>",
        certificate_details(signers, chains, names),
    ]
    people = sum(1 for certificate in allowed if certificate.person)
    parts.append("<h3>Certificates that may sign</h3>")
    if allowed:
        parts.append(
            f"<p>The lists name {len(allowed)} certificates that may sign them. "
            f"{len(allowed) - people} are certificates of an organisation. "
            f"{people} are certificates of natural persons. This page gives the fingerprint "
            "and the type of each certificate. The names are in the list files.</p>"
        )
        parts.append(certificate_details(allowed, chains, names))
    for label in without:
        parts.append(f"<p>The {html.escape(label)} list names no certificate.</p>")
    return "".join(parts)


def build(root: Path, out: Path, now: datetime) -> None:
    """Write the page for the repository at `root` to `out`."""
    built = now.strftime("%Y-%m-%d")
    state: check.State = json.loads((root / "state.json").read_text())
    records = (root / "checks.jsonl").read_text().splitlines()
    checked = str(json.loads(records[-1])["time"]) if records else ""
    basemap = check.mapping(json.loads((root / "page" / "basemap.json").read_text()))
    chains_path = root / "chains.json"
    chains = (
        check.mapping(json.loads(chains_path.read_text()))
        if chains_path.exists()
        else {}
    )
    names = {
        code: str(check.mapping(country)["name"])
        for code, country in check.mapping(basemap["countries"]).items()
    }
    lists = [
        read_listed(name, root, state, built)
        for name, (api, _, _) in check.LISTS.items()
        if api == check.API
    ]
    data = {
        "names": names,
        "lists": {
            listed.name: {
                "label": listed.label,
                "definition": DEFINITIONS[listed.name],
                "countries": countries(listed),
            }
            for listed in lists
        },
    }
    listed_codes = {code for listed in lists for code in countries(listed)}
    replacements = {
        "{{DEFS}}": defs(basemap),
        "{{CHECKED}}": checked_text(checked),
        "{{TABS}}": tabs(lists),
        "{{MAP}}": map_svg(basemap, listed_codes),
        "{{ENTRIES}}": entries_table(lists, names),
        "{{FACTS}}": "".join(facts(listed, checked) for listed in lists),
        "{{SIGNING}}": signing(lists, chains, names),
        # "<" is written as an escape so no list text can end or alter the script element.
        "{{DATA}}": json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace(
            "<", "\\u003c"
        ),
    }
    page = (root / "page" / "template.html").read_text(encoding="utf-8")
    for placeholder, value in replacements.items():
        page = page.replace(placeholder, value)
    out.mkdir(parents=True, exist_ok=True)
    (out / "index.html").write_text(page, encoding="utf-8")


def main() -> int:
    root = Path(__file__).parent
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "site"
    build(root, out, datetime.now(UTC))
    print(out / "index.html")
    return 0


if __name__ == "__main__":
    sys.exit(main())
