"""Usage: python3 chains.py

Writes chains.json from the newest stored file of each production list: for
every certificate that signed one of those files, every certificate they name
in the pointer to their own address and every certificate of a service of one
of their entries, the type and the period of the certificate, the issuer
certificate, the signature under it, the services of the issuer's national
trusted list that name it, and the answer of its OCSP responder. Needs the
openssl command.
"""

import base64
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import check

LOTL = "https://ec.europa.eu/tools/lotl/eu-lotl.xml"
CERTIFICATE_LIMIT = 1_000_000
LIST_LIMIT = 5_000_000
NS = "{http://uri.etsi.org/02231/v2#}"
TYPES = "{http://uri.etsi.org/02231/v2/additionaltypes#}"
LANG = "{http://www.w3.org/XML/1998/namespace}"
XML_LIST = "application/vnd.etsi.tsl+xml"
LIST_CODES = {"GR": "EL", "GB": "UK"}
PEM_CERTIFICATE = re.compile(
    r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.DOTALL
)
PERSON_NAME = re.compile(r"(?:^|,)(?:GN|SN)=")
OCSP_ANSWER = re.compile(r"^.+: (good|revoked|unknown)$", re.MULTILINE)
OCSP_UPDATE = re.compile(r"This Update: *(.+)")

Openssl = Callable[[list[str], bytes], tuple[int, str]]


@dataclass(frozen=True)
class Details:
    subject: str = ""
    issuer: str = ""
    ca_issuers: str = ""
    ocsp: str = ""
    start: str = ""
    end: str = ""
    ski: bytes = b""
    aki: bytes = b""


@dataclass
class Certificate:
    der: bytes
    signed: list[str] = field(default_factory=list)
    may_sign: list[str] = field(default_factory=list)
    listed: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Service:
    matched: str
    provider: str
    service: str
    type: str
    status: str
    since: str


@dataclass(frozen=True)
class Scheme:
    territory: str
    sequence: str
    issued: str


@dataclass
class Lists:
    european: ET.Element | str
    national: dict[str, ET.Element | str] = field(default_factory=dict)


def run_openssl(arguments: list[str], stdin: bytes = b"") -> tuple[int, str]:
    """The exit status and the standard output of one openssl command."""
    completed = subprocess.run(
        ["openssl", *arguments], input=stdin, capture_output=True, check=False
    )
    return completed.returncode, completed.stdout.decode("utf-8", "replace")


def attribute(name: str, key: str) -> str:
    """The value of one attribute of a distinguished name."""
    found = re.search(rf"(?:^|,){key}=([^,]*)", name)
    return str(found.group(1)) if found else ""


def access_address(printed: str, label: str) -> str:
    """The first http or https address of one Authority Information Access label."""
    addresses: list[str] = re.findall(rf"{label} - URI:(\S+)", printed)
    for address in addresses:
        if urlsplit(address).scheme in ("http", "https"):
            return address
    return ""


def subject_type(subject: str) -> str:
    """`natural person` for a subject with a given name or a surname, else `organisation`."""
    return "natural person" if PERSON_NAME.search(subject) else "organisation"


def key_identifier(printed: str, label: str) -> bytes:
    """The bytes of one key identifier extension of a printed certificate."""
    found = re.search(
        rf"{label} Key Identifier: ?\n\s+(?:keyid:)?([0-9A-Fa-f:]+)", printed
    )
    if found is None:
        return b""
    try:
        return bytes.fromhex(found.group(1).replace(":", ""))
    except ValueError:
        return b""


def read_certificate(der: bytes, openssl: Openssl) -> Details:
    """The names, the addresses, the period and the key identifiers of one certificate."""
    status, printed = openssl(
        [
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
            "-ext",
            "subjectKeyIdentifier,authorityKeyIdentifier,authorityInfoAccess",
        ],
        der,
    )
    if status != 0:
        return Details()
    fields = dict(line.split("=", 1) for line in printed.splitlines() if "=" in line)
    return Details(
        subject=fields.get("subject", ""),
        issuer=fields.get("issuer", ""),
        ca_issuers=access_address(printed, "CA Issuers"),
        ocsp=access_address(printed, "OCSP"),
        start=fields.get("notBefore", "")[:10],
        end=fields.get("notAfter", "")[:10],
        ski=key_identifier(printed, "Subject"),
        aki=key_identifier(printed, "Authority"),
    )


def pem(der: bytes) -> bytes:
    """One certificate as PEM."""
    encoded = base64.b64encode(der).decode()
    lines = "\n".join(encoded[at : at + 64] for at in range(0, len(encoded), 64))
    return f"-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n".encode()


def pem_certificates(text: str) -> list[bytes]:
    """The DER of each PEM certificate in a text."""
    found: list[bytes] = []
    for block in PEM_CERTIFICATE.findall(text):
        try:
            found.append(base64.b64decode("".join(block.split()), validate=True))
        except ValueError:
            continue
    return found


def response_certificates(body: bytes, openssl: Openssl) -> list[bytes]:
    """The DER of each certificate of one response, a certificate or a PKCS#7 bundle."""
    text = body.decode("utf-8", "replace")
    if "-----BEGIN PKCS7-----" in text:
        status, printed = openssl(
            ["pkcs7", "-inform", "PEM", "-print_certs", "-outform", "PEM"], body
        )
        return pem_certificates(printed) if status == 0 else []
    if "-----BEGIN CERTIFICATE-----" in text:
        return pem_certificates(text)
    status, printed = openssl(
        ["pkcs7", "-inform", "DER", "-print_certs", "-outform", "PEM"], body
    )
    if status == 0:
        return pem_certificates(printed)
    return [body] if read_certificate(body, openssl).subject else []


def fetched(fetch: check.Fetch, address: str, limit: int) -> bytes | None:
    """The first `limit` bytes of a 200 response, None when the address gave another."""
    response = check.fetch_with_retry(fetch, address)
    if isinstance(response, str) or response.status != 200:
        return None
    return response.body[:limit]


def issuer_certificate(
    address: str, name: str, fetch: check.Fetch, openssl: Openssl
) -> bytes | str:
    """The certificate at a CA Issuers address whose subject is the given name."""
    body = fetched(fetch, address, CERTIFICATE_LIMIT)
    found = [] if body is None else response_certificates(body, openssl)
    if not found:
        return "the CA Issuers address did not answer with a certificate"
    for der in found:
        if read_certificate(der, openssl).subject == name:
            return der
    return "no certificate at the CA Issuers address has the issuer's name"


def verified(der: bytes, issuer: bytes, openssl: Openssl) -> str:
    """`verified` when openssl accepts the signature under the issuer, else `failed`."""
    with tempfile.TemporaryDirectory() as name:
        certificate_file = Path(name) / "certificate.pem"
        issuer_file = Path(name) / "issuer.pem"
        certificate_file.write_bytes(pem(der))
        issuer_file.write_bytes(pem(issuer))
        status, _ = openssl(
            [
                "verify",
                "-partial_chain",
                "-no_check_time",
                "-trusted",
                str(issuer_file),
                str(certificate_file),
            ],
            b"",
        )
    return "verified" if status == 0 else "failed"


def revocation(
    der: bytes, issuer: bytes, responder: str, openssl: Openssl
) -> dict[str, object]:
    """The OCSP responder's answer for one certificate, else the reason there is none."""
    if not responder:
        return {"reason": "no OCSP responder in the certificate"}
    with tempfile.TemporaryDirectory() as name:
        certificate_file = Path(name) / "certificate.pem"
        issuer_file = Path(name) / "issuer.pem"
        certificate_file.write_bytes(pem(der))
        issuer_file.write_bytes(pem(issuer))
        _, printed = openssl(
            [
                "ocsp",
                "-issuer",
                str(issuer_file),
                "-cert",
                str(certificate_file),
                "-url",
                responder,
                "-no_nonce",
                "-noverify",
            ],
            b"",
        )
    answer = OCSP_ANSWER.search(printed)
    if answer is None:
        return {"reason": "the OCSP responder gave no answer"}
    update = OCSP_UPDATE.search(printed)
    return {
        "answer": answer.group(1),
        "this_update": update.group(1).strip() if update else "",
        "responder_signature": "not verified",
    }


def trusted_list(fetch: check.Fetch, address: str, reason: str) -> ET.Element | str:
    """The root element of the trusted list at one address, else the given reason."""
    body = fetched(fetch, address, LIST_LIMIT)
    if body is None:
        return reason
    try:
        return ET.fromstring(body)
    except ET.ParseError:
        return reason


def european_list(fetch: check.Fetch) -> ET.Element | str:
    """The root element of the EU list of trusted lists, else the reason there is none."""
    return trusted_list(
        fetch, LOTL, "the EU list of trusted lists did not answer with a list"
    )


def english(element: ET.Element | None) -> str:
    """The `en` value of a multilingual name, else its first value."""
    first = ""
    for entry in element.iter(NS + "Name") if element is not None else ():
        value = entry.text or ""
        if entry.get(LANG + "lang") == "en":
            return value
        first = first or value
    return first


def identifiers(element: ET.Element, tag: str) -> list[bytes]:
    """The bytes of each base64 value of one tag under an element."""
    found: list[bytes] = []
    for entry in element.iter(tag):
        try:
            found.append(
                base64.b64decode("".join((entry.text or "").split()), validate=True)
            )
        except ValueError:
            continue
    return found


def scheme_facts(root: ET.Element) -> Scheme:
    """The territory, the sequence number and the issue time one list states."""
    information = root.find(NS + "SchemeInformation")
    if information is None:
        return Scheme("", "", "")
    return Scheme(
        territory=information.findtext(NS + "SchemeTerritory") or "",
        sequence=information.findtext(NS + "TSLSequenceNumber") or "",
        issued=information.findtext(NS + "ListIssueDateTime") or "",
    )


def pointer_address(european: ET.Element, country: str) -> str:
    """The address of the XML form of one country's list in the list of trusted lists."""
    for pointer in european.iter(NS + "OtherTSLPointer"):
        territory = ""
        mime = ""
        for other in pointer.iter(NS + "OtherInformation"):
            territory = other.findtext(NS + "SchemeTerritory") or territory
            mime = other.findtext(TYPES + "MimeType") or mime
        if territory == country and mime == XML_LIST:
            return pointer.findtext(NS + "TSLLocation") or ""
    return ""


def list_services(
    root: ET.Element, issuer: bytes, ski: bytes, aki: bytes
) -> list[Service]:
    """Each service of one trusted list that names the issuer, with how it matched."""
    found: list[Service] = []
    for provider in root.iter(NS + "TrustServiceProvider"):
        name = english(provider.find(f"{NS}TSPInformation/{NS}TSPName"))
        for service in provider.iter(NS + "TSPService"):
            information = service.find(NS + "ServiceInformation")
            if information is None:
                continue
            keys = identifiers(information, NS + "X509SKI")
            if issuer in identifiers(information, NS + "X509Certificate"):
                matched = "certificate"
            elif ski and ski in keys:
                matched = "subject key identifier"
            elif aki and aki in keys:
                matched = "authority key identifier"
            else:
                continue
            kind = information.findtext(NS + "ServiceTypeIdentifier") or ""
            status = information.findtext(NS + "ServiceStatus") or ""
            found.append(
                Service(
                    matched=matched,
                    provider=name,
                    service=english(information.find(NS + "ServiceName")),
                    type=kind.split("/Svctype/")[-1],
                    status=status.rsplit("/", 1)[-1],
                    since=information.findtext(NS + "StatusStartingTime") or "",
                )
            )
    return found


def listing(
    issuer: bytes, details: Details, lists: Lists, fetch: check.Fetch
) -> dict[str, object]:
    """The services of the issuer's national trusted list that name the issuer."""
    if isinstance(lists.european, str):
        return {"reason": lists.european}
    country = attribute(details.subject, "C")
    address = pointer_address(lists.european, LIST_CODES.get(country, country))
    if not address:
        return {"reason": "no trusted list for the issuer's country"}
    if address not in lists.national:
        lists.national[address] = trusted_list(
            fetch, address, "the national trusted list did not answer with a list"
        )
    root = lists.national[address]
    if isinstance(root, str):
        return {"reason": root}
    services = list_services(root, issuer, details.ski, details.aki)
    if not services:
        return {
            "reason": "no service of the national trusted list names the issuer certificate"
        }
    national = scheme_facts(root)
    european = scheme_facts(lists.european)
    return {
        "territory": national.territory,
        "sequence": national.sequence,
        "issued": national.issued,
        "european": {"sequence": european.sequence, "issued": european.issued},
        "services": [asdict(service) for service in services],
    }


def without_issuer(reason: str) -> dict[str, object]:
    """The record of a certificate whose issuer certificate was not read."""
    return {
        "issuer": {"reason": reason},
        "signature": "not attempted",
        "list": {"reason": "not attempted"},
        "revocation": {"reason": "the issuer certificate was not read"},
    }


def chain(
    der: bytes, fetch: check.Fetch, openssl: Openssl, lists: Lists
) -> dict[str, object]:
    """The issuer, the signature under it, the listed services and the OCSP answer."""
    details = read_certificate(der, openssl)
    if not details.ca_issuers:
        return without_issuer("no CA Issuers address in the certificate")
    issuer = issuer_certificate(details.ca_issuers, details.issuer, fetch, openssl)
    if isinstance(issuer, str):
        return without_issuer(issuer)
    issuer_details = read_certificate(issuer, openssl)
    return {
        "issuer": {
            "cn": attribute(issuer_details.subject, "CN"),
            "o": attribute(issuer_details.subject, "O"),
            "c": attribute(issuer_details.subject, "C"),
            "sha256": hashlib.sha256(issuer).hexdigest(),
            "address": details.ca_issuers,
        },
        "signature": verified(der, issuer, openssl),
        "list": listing(issuer, issuer_details, lists, fetch),
        "revocation": revocation(der, issuer, details.ocsp, openssl),
    }


def certificate_record(
    certificate: Certificate, fetch: check.Fetch, openssl: Openssl, lists: Lists
) -> dict[str, object]:
    """The facts, the chain and the OCSP answer recorded for one certificate."""
    details = read_certificate(certificate.der, openssl)
    kind = subject_type(details.subject)
    record: dict[str, object] = {
        "type": kind,
        "from": details.start,
        "until": details.end,
    }
    if (
        certificate.listed
        and not (certificate.signed or certificate.may_sign)
        and kind == "organisation"
    ):
        record["subject"] = details.subject
    for key, names in (
        ("signed", certificate.signed),
        ("may_sign", certificate.may_sign),
        ("listed", certificate.listed),
    ):
        if names:
            record[key] = names
    record.update(chain(certificate.der, fetch, openssl, lists))
    return record


def pointer_certificates(information: dict[str, object], address: str) -> list[str]:
    """The base64 certificate each pointer to one address names, once each."""
    found: list[str] = []
    for pointer in check.array(information.get("PointersToOtherLoTE")):
        if check.mapping(pointer).get("LoTELocation") != address:
            continue
        for identity in check.array(
            check.mapping(pointer).get("ServiceDigitalIdentities")
        ):
            for certificate in check.array(
                check.mapping(identity).get("X509Certificates")
            ):
                value = check.mapping(certificate).get("val")
                if isinstance(value, str):
                    found.append(value)
    return list(dict.fromkeys(found))


def service_certificates(lote: dict[str, object]) -> list[str]:
    """The base64 certificate of each service of each entry of one list file, once each."""
    found: list[str] = []
    for entry in check.array(lote.get("TrustedEntitiesList")):
        for service in check.array(check.mapping(entry).get("TrustedEntityServices")):
            information = check.mapping(
                check.mapping(service).get("ServiceInformation")
            )
            identity = check.mapping(information.get("ServiceDigitalIdentity"))
            for certificate in check.array(identity.get("X509Certificates")):
                value = check.mapping(certificate).get("val")
                if isinstance(value, str):
                    found.append(value)
    return list(dict.fromkeys(found))


def stored_certificates(root: Path, state: check.State) -> dict[str, Certificate]:
    """Every certificate of the newest stored file of each production list, by SHA-256."""
    found: dict[str, Certificate] = {}
    for name, (api, _, _) in check.LISTS.items():
        if api != check.API:
            continue
        body = check.previous_body(root / "archive" / name)
        if body is None:
            continue
        contents = check.read_contents(body)
        if contents is None:
            continue
        address = state.get(name, {}).get("address", "").partition(" ")[2]
        header = check.mapping(json.loads(check.segment(body.strip().split(b".")[0])))
        lote = check.mapping(check.mapping(json.loads(contents.payload)).get("LoTE"))
        information = check.mapping(lote.get("ListAndSchemeInformation"))
        for value in check.array(header.get("x5c"))[:1]:
            if isinstance(value, str):
                found.setdefault(
                    check.fingerprint(value), Certificate(base64.b64decode(value))
                ).signed.append(name)
        for value in pointer_certificates(information, address):
            found.setdefault(
                check.fingerprint(value), Certificate(base64.b64decode(value))
            ).may_sign.append(name)
        for value in service_certificates(lote):
            found.setdefault(
                check.fingerprint(value), Certificate(base64.b64decode(value))
            ).listed.append(name)
    return found


def main() -> int:
    root = Path(__file__).parent
    state: check.State = json.loads((root / "state.json").read_text())
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    lists = Lists(european_list(check.fetch_url))
    recorded = {
        "recorded": now,
        "certificates": {
            key: certificate_record(certificate, check.fetch_url, run_openssl, lists)
            for key, certificate in sorted(stored_certificates(root, state).items())
        },
    }
    path = root / "chains.json"
    path.write_text(json.dumps(recorded, indent=2, ensure_ascii=False) + "\n")
    print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
