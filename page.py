"""Usage: python3 page.py production|acceptance [OUT]

Writes OUT/index.html (default site/index.html) from one environment's
state.json, checks.jsonl and archive/. Needs the openssl command.
"""

import base64
import hashlib
import html
import json
import subprocess
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import check

USAGE = "Usage: python3 page.py production|acceptance [OUT]"
ALL = "ALL"
LABELS = {
    "WALLET": "Wallet Providers",
    "PID": "PID Providers",
    "WRPAC": "WRPAC Providers",
    "WRPRC": "WRPRC Providers",
    "REGISTRARS_REGISTERS": "Registrars & Registers",
    "PUB_EAA": "Pub-EAA Providers",
    "MDL": "mDL Providers",
}
DEFINITIONS = {
    "WALLET": "Organisations that provide a wallet.",
    "PID": "Issuers of a person's official identity data.",
    "WRPAC": "Certificate authorities that issue access certificates to relying parties.",
    "WRPRC": "Issuers of relying party registration certificates.",
    "REGISTRARS_REGISTERS": "National registers of relying parties and their registrars.",
    "PUB_EAA": "Public bodies that issue attestations.",
    "MDL": "Issuers of mobile driving licences.",
}
EUR_LEX = "https://eur-lex.europa.eu/eli/reg_impl"
WALLET_ACT = (
    "Implementing Regulation (EU) 2024/2979, Article 2",
    f"{EUR_LEX}/2024/2979/oj#art_2",
)
RELYING_ACT = (
    "Implementing Regulation (EU) 2025/848, Article 2",
    f"{EUR_LEX}/2025/848/oj#art_2",
)
ACTS = {
    "WALLET": WALLET_ACT,
    "PID": WALLET_ACT,
    "WRPAC": RELYING_ACT,
    "WRPRC": RELYING_ACT,
    "REGISTRARS_REGISTERS": RELYING_ACT,
    "PUB_EAA": (
        "Implementing Regulation (EU) 2025/1569, Article 6",
        f"{EUR_LEX}/2025/1569/oj#art_6",
    ),
}
MDL_TEXT = "European Commission, eIDAS Dashboard, Mobile driving license Providers"
MDL_PAGE = "/lists-of-trusted-entities/mdl-providers"
REPOSITORY = "https://github.com/pipe23-org/eudi-trusted-lists"
MAP_CODES = {"EL": "GR", "UK": "GB"}
HEADINGS = (
    "Country",
    "Organisation",
    "Service",
    "Service type",
    "Status",
    "Certificate from",
    "Certificate until",
    "Certificate state",
)
LINK_SCHEMES = ("http", "https", "mailto")


@dataclass(frozen=True)
class Page:
    title: str
    note: str
    issue: str
    chains: str
    dashboard: str
    lists: str
    entry: str


PAGES = {
    "production": Page(
        title="EUDI Wallet: trusted entities by country",
        note="",
        issue=f"{REPOSITORY}/issues/1",
        chains=f"{REPOSITORY}/blob/main/production/chains.json",
        dashboard="https://eidas.ec.europa.eu/efda/wallet",
        lists="lists",
        entry="an entry",
    ),
    "acceptance": Page(
        title="EUDI Wallet: trusted entities by country (test lists)",
        note=(
            "This page shows the Commission's test lists. The entries are test data and"
            " say nothing about any member state. The real lists are on"
            ' <a href="https://pipe23.org/eudi-trusted-lists/">the main page</a>. '
        ),
        issue=f"{REPOSITORY}/issues?q=label%3Alist-change-acceptance",
        chains=f"{REPOSITORY}/blob/main/acceptance/chains.json",
        dashboard="https://acceptance.eidas.ec.europa.eu/efda/wallet",
        lists="test lists",
        entry="a test entry",
    ),
}


@dataclass(frozen=True)
class Certificate:
    fingerprint: str
    start: str
    end: str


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
    entries: list[dict[str, object]]


def read_certificate(der: bytes) -> Certificate:
    """The SHA-256 and the period of one certificate."""
    printed = subprocess.run(
        [
            "openssl",
            "x509",
            "-inform",
            "DER",
            "-noout",
            "-startdate",
            "-enddate",
            "-dateopt",
            "iso_8601",
        ],
        input=der,
        capture_output=True,
        check=True,
    ).stdout.decode("utf-8", "replace")
    fields = dict(line.split("=", 1) for line in printed.splitlines() if "=" in line)
    return Certificate(
        fingerprint=hashlib.sha256(der).hexdigest(),
        start=fields.get("notBefore", "")[:10],
        end=fields.get("notAfter", "")[:10],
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


def uri_values(values: object) -> list[str]:
    """The `uriValue` of each address of one address field."""
    found: list[str] = []
    for entry in check.array(values):
        value = check.mapping(entry).get("uriValue")
        if isinstance(value, str):
            found.append(value)
    return found


def read_entries(records: list[object], built: str) -> list[dict[str, object]]:
    """The country, name, addresses and services of each entry of a list file."""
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
                            "sha256": certificate.fingerprint,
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
                "information": uri_values(information.get("TEInformationURI")),
                "electronic": uri_values(
                    check.mapping(information.get("TEAddress")).get(
                        "TEElectronicAddress"
                    )
                ),
                "services": services,
            }
        )
    return entries


def read_listed(name: str, directory: Path, state: check.State, built: str) -> Listed:
    """What the state and the newest stored file say about one list."""
    values = state.get(name, {})
    address = values.get("address", "").partition(" ")[2]
    listed = Listed(
        name=name,
        label=LABELS[name],
        address=address,
        status=values.get("list", "not checked").split(" ")[0],
        published=values.get("published", "not checked"),
        versions=stored(directory / "archive" / name),
        scheme="",
        contents=None,
        entries=[],
    )
    if not listed.versions:
        return listed
    body = listed.versions[-1].read_bytes()
    listed.contents = check.read_contents(body)
    if listed.contents is None:
        return listed
    lote = check.mapping(check.mapping(json.loads(listed.contents.payload)).get("LoTE"))
    information = check.mapping(lote.get("ListAndSchemeInformation"))
    listed.scheme = english(information.get("SchemeName"))
    listed.entries = read_entries(check.array(lote.get("TrustedEntitiesList")), built)
    return listed


def map_code(country: str) -> str:
    """The base map's code for a country code a list states."""
    return MAP_CODES.get(country, country)


def countries(listed: Listed) -> dict[str, list[dict[str, object]]]:
    """The entries of one list by base map country code."""
    found: dict[str, list[dict[str, object]]] = {}
    for entry in listed.entries:
        found.setdefault(map_code(str(entry["country"])), []).append(
            {**entry, "list": listed.name, "label": listed.label}
        )
    return found


def all_countries(lists: list[Listed]) -> dict[str, list[dict[str, object]]]:
    """The entries of every list by base map country code."""
    found: dict[str, list[dict[str, object]]] = {}
    for listed in lists:
        for code, entries in countries(listed).items():
            found.setdefault(code, []).extend(entries)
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
    """One tab for every list together, then one tab per list."""
    return (
        f'<button role="tab" data-list="{ALL}" aria-selected="false">All</button>'
        + "".join(
            f'<button role="tab" data-list="{listed.name}" aria-selected="false">'
            f"{html.escape(listed.label)}</button>"
            for listed in lists
        )
    )


def entry_rows(
    entry: dict[str, object], names: dict[str, str]
) -> list[tuple[list[str], dict[str, object]]]:
    """The cells and the certificate of one row per certificate of each service of one entry."""
    country = str(entry["country"])
    rows: list[tuple[list[str], dict[str, object]]] = []
    for service in check.array(entry["services"]):
        details = check.mapping(service)
        for period in check.array(details["certificates"]) or [{}]:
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
            rows.append((cells, certificate))
    return sorted(rows, key=lambda row: row[0])


def entries_table(
    lists: list[Listed], names: dict[str, str], chains: dict[str, object]
) -> str:
    """One row per certificate of each service of each entry, each followed by the row it opens to."""
    blocks: list[tuple[list[str], str]] = []
    for listed in lists:
        for entry in listed.entries:
            rows = entry_rows(entry, names)
            if not rows:
                continue
            anchor = f"{listed.name.lower()}-{entry['anchor']}"
            attributes = (
                f'data-entry="{anchor}" data-list="{listed.name}" '
                f'data-cc="{map_code(str(entry["country"]))}"'
            )
            block = "".join(
                f'<tr class="cert" id="{anchor}-{index + 1}" {attributes}>'
                '<td><button aria-expanded="false" aria-label="Details"></button></td>'
                + f"<td>{html.escape(cells[0])}</td>"
                f'<td class="col-list">{html.escape(listed.label)}</td>'
                + "".join(f"<td>{html.escape(cell)}</td>" for cell in cells[1:])
                + f'</tr><tr class="drill" {attributes}><td></td>'
                f'<td colspan="{len(HEADINGS) + 1}">'
                f"{certificate_drill(certificate, entry, chains, names)}</td></tr>"
                for index, (cells, certificate) in enumerate(rows)
            )
            blocks.append((rows[0][0], block))
    return (
        '<p id="no-entries" class="sub"></p><div class="scroll"><table id="entries-table"><thead><tr>'
        f"<th></th><th>{HEADINGS[0]}</th>"
        '<th class="col-list">List</th>'
        + "".join(f"<th>{heading}</th>" for heading in HEADINGS[1:])
        + "</tr></thead><tbody>"
        + "".join(block for _, block in sorted(blocks))
        + "</tbody></table></div>"
    )


def cited(page: Page) -> dict[str, tuple[str, str]]:
    """The text each list's definition cites and where it is, by list."""
    return ACTS | {"MDL": (MDL_TEXT, page.dashboard + MDL_PAGE)}


def citations(page: Page) -> list[tuple[str, str]]:
    """The texts the definitions cite, once each, in the order of the lists."""
    return list(dict.fromkeys(cited(page).values()))


def citation_number(name: str, page: Page) -> int | None:
    """The number of the text one list's definition cites, None when it cites none."""
    text = cited(page).get(name)
    return citations(page).index(text) + 1 if text else None


def references(page: Page) -> str:
    """The numbered list of the texts the definitions cite."""
    items = "".join(
        f'<li id="cite-{number}"><a href="{html.escape(address)}">{html.escape(text)}</a></li>'
        for number, (text, address) in enumerate(citations(page), start=1)
    )
    return f"<ol>{items}</ol>"


def addresses(lists: list[Listed]) -> str:
    """The address of each list, as a list of links."""
    items = "".join(
        f"<li>{html.escape(listed.label)}: "
        f'<a href="{html.escape(listed.address)}">{html.escape(listed.address)}</a></li>'
        for listed in lists
    )
    return f"<ul>{items}</ul>"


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


def revocation_rows(revocation: dict[str, object]) -> list[tuple[str, str]]:
    """The row of the OCSP answer, and the row for the responder's own signature."""
    reason = revocation.get("reason")
    if isinstance(reason, str):
        return [("Revocation", html.escape(reason))]
    return [
        (
            "Revocation",
            html.escape(
                f"{revocation.get('answer', '')}, "
                f"this update {revocation.get('this_update', '')}"
            ),
        ),
        (
            "Responder signature",
            html.escape(str(revocation.get("responder_signature", ""))),
        ),
    ]


def chain_facts(record: dict[str, object], names: dict[str, str]) -> str:
    """The facts table of one certificate's chain, or the line stating there is none."""
    if not record:
        return "<p>No chain is recorded.</p>"
    body = "".join(
        f"<tr><th>{key}</th><td>{value}</td></tr>"
        for key, value in chain_rows(record, names)
    )
    return f'<table class="facts">{body}</table>'


def chain_rows(
    record: dict[str, object], names: dict[str, str]
) -> list[tuple[str, str]]:
    """One row per fact of one certificate's chain."""
    rows: list[tuple[str, str]] = []
    issuer = check.mapping(record.get("issuer"))
    reason = issuer.get("reason")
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
    rows += revocation_rows(check.mapping(record.get("revocation")))
    return rows


def address_link(address: str) -> str:
    """One address as a link when its scheme is http, https or mailto, else as text."""
    escaped = html.escape(address)
    if urlsplit(address).scheme in LINK_SCHEMES:
        return f'<a href="{escaped}">{escaped}</a>'
    return escaped


def address_rows(entry: dict[str, object]) -> list[tuple[str, str]]:
    """One row per information address and per electronic address of one entry."""
    rows = [
        ("Information address", address_link(str(address)))
        for address in check.array(entry.get("information"))
    ]
    return rows + [
        ("Electronic address", address_link(str(address)))
        for address in check.array(entry.get("electronic"))
    ]


def certificate_drill(
    certificate: dict[str, object],
    entry: dict[str, object],
    chains: dict[str, object],
    names: dict[str, str],
) -> str:
    """The table one row opens to: the certificate's SHA-256, its chain and the entry's addresses."""
    sha256 = str(certificate.get("sha256", ""))
    record = check.mapping(check.mapping(chains.get("certificates")).get(sha256))
    rows: list[tuple[str, str]] = []
    if not sha256:
        rows.append(("Certificate", "The service has no certificate."))
    else:
        rows.append(("SHA-256", f"<code>{sha256}</code>"))
        rows += (
            chain_rows(record, names)
            if record
            else [("Chain", "No chain is recorded.")]
        )
    rows += address_rows(entry)
    body = "".join(f"<tr><th>{key}</th><td>{value}</td></tr>" for key, value in rows)
    return f'<table class="facts">{body}</table>'


def build(root: Path, environment: str, out: Path, now: datetime) -> None:
    """Write one environment's page of the repository at `root` to `out`."""
    built = now.strftime("%Y-%m-%d")
    page = PAGES[environment]
    directory = root / environment
    state: check.State = json.loads((directory / "state.json").read_text())
    log = directory / "checks.jsonl"
    records = log.read_text().splitlines() if log.exists() else []
    checked = str(json.loads(records[-1])["time"]) if records else ""
    basemap = check.mapping(json.loads((root / "page" / "basemap.json").read_text()))
    chains_path = directory / "chains.json"
    chains = (
        check.mapping(json.loads(chains_path.read_text()))
        if chains_path.exists()
        else {}
    )
    names = {
        code: str(check.mapping(country)["name"])
        for code, country in check.mapping(basemap["countries"]).items()
    }
    lists = [read_listed(name, directory, state, built) for name in LABELS]
    data = {
        "names": names,
        "test": page.lists != "lists",
        "lists": {
            ALL: {
                "label": f"All {page.lists}",
                "definition": "",
                "cite": None,
                "countries": all_countries(lists),
            }
        }
        | {
            listed.name: {
                "label": listed.label,
                "definition": DEFINITIONS[listed.name],
                "cite": citation_number(listed.name, page),
                "countries": countries(listed),
            }
            for listed in lists
        },
    }
    listed_codes = {code for listed in lists for code in countries(listed)}
    replacements = {
        "{{TITLE}}": page.title,
        "{{NOTE}}": page.note,
        "{{ISSUE}}": page.issue,
        "{{CHAINS}}": page.chains,
        "{{DASHBOARD}}": page.dashboard,
        "{{LISTS}}": page.lists,
        "{{AN_ENTRY}}": page.entry,
        "{{DEFS}}": defs(basemap),
        "{{CHECKED}}": checked_text(checked),
        "{{TABS}}": tabs(lists),
        "{{MAP}}": map_svg(basemap, listed_codes),
        "{{ENTRIES}}": entries_table(lists, names, chains),
        "{{ADDRESSES}}": addresses(lists),
        "{{REFERENCES}}": references(page),
        # "<" is written as an escape so no list text can end or alter the script element.
        "{{DATA}}": json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace(
            "<", "\\u003c"
        ),
    }
    text = (root / "page" / "template.html").read_text(encoding="utf-8")
    for placeholder, value in replacements.items():
        text = text.replace(placeholder, value)
    out.mkdir(parents=True, exist_ok=True)
    (out / "index.html").write_text(text, encoding="utf-8")


def main(arguments: list[str]) -> int:
    environment = check.chosen(arguments)
    if not environment:
        print(USAGE, file=sys.stderr)
        return 2
    root = Path(__file__).parent
    out = Path(arguments[1]) if len(arguments) > 1 else root / "site"
    build(root, environment, out, datetime.now(UTC))
    print(out / "index.html")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
