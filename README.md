# eudi-trusted-lists

A check, run four times a day, of the EUDI Wallet lists of trusted entities on the European Commission's eIDAS Dashboard. For each of the seven lists on the production host (wallet providers, PID providers, WRPAC providers, WRPRC providers, Pub-EAA providers, mDL providers, registrars and registers) and for the WRPRC providers list on the acceptance host it records the dashboard's publication answer, the list address the dashboard names, and the HTTP status of that address. Each new list file is stored in the repository with the response headers of the request that fetched it. A change in any recorded value is reported as a comment on a GitHub issue. The repository is experimental and unstable.

## Usage

```
python3 check.py
python3 chains.py
python3 page.py
python3 -m unittest discover -s tests
```

`check.py` needs Python 3.11 or later and no packages. `chains.py` and `page.py` also need the `openssl` command. `chains.py` fetches the issuer certificate, the national trusted list and the OCSP responder of each certificate of the newest stored file of each production list, and rewrites `chains.json`. `page.py` builds `site/index.html` from the stored files and `chains.json`: a page of the production lists by country, with the certificates of each entry's services and the entry's own addresses under its rows. Output of the first run:

```
2026-11-23: WALLET changed, PID changed, WRPAC changed, PUB_EAA changed, MDL changed, REGISTRARS_REGISTERS changed
```

A second run with no change:

```
2026-11-23: unchanged
```

## Files

- `state.json`: the last recorded values of each list. `published` is the HTTP status and body of `checkIfListIsPublished`. `address` is the HTTP status and `url` of the dashboard's hyperlink for the list. `list` is the HTTP status of that address, followed by the byte length and SHA-256 of the body when the status is 200.
- `checks.jsonl`: one line per run, with the UTC time, whether anything changed, and the recorded values.
- `archive/<list>/<time>-<file name>`: a list file as received, stored when the status is 200 and the `list` value differs from the previous run's. `<time>` is the UTC time of the run and `<file name>` is the last segment of the list address.
- `archive/<list>/<time>-<file name>.headers`: the response headers of the request that fetched the file beside it, one `name: value` line per header, in the order received.
- `chains.json`: one record per certificate of the newest stored file of each production list, keyed by SHA-256. It covers the certificate that signed the file, the certificates the file names in the pointer to the list's own address, and the certificates of the services of its entries. A record states whether the subject is an organisation or a natural person, the validity dates, the lists the certificate signed, the lists that name it in their pointer and the lists whose entries hold it, the issuer certificate at the CA Issuers address of the Authority Information Access extension, whether `openssl verify` accepts the signature under that issuer, each service of the issuer's national trusted list that names the issuer certificate with the sequence number and the issue time of that list and of the EU list of trusted lists, and the answer of the OCSP responder named in the certificate with the responder's This Update time. A recorded answer states that the responder's signature is not verified. Of the certificate subjects, the file records only the subject of an entry's service certificate that belongs to an organisation. `chains.py` needs the `openssl` command and rewrites the whole file on each run.
- `page/template.html`, `page/basemap.json`: the page's template and its map of country outlines, from Natural Earth.
- `site/`: the page as built, not committed.
- `reports/`: one Markdown file per changed list, written by `check.py` and not committed.
- The `list-change` issue: one comment per changed list, from the `nightly` workflow.

A comment names each recorded value that changed, then the contents of a new list file. For the first file stored for a list it states the sequence number, the issue time, the next update, the signing time and the signing certificate, with one line per trusted entity. For a later file it states each of those values that differs from the file stored before it, the certificates added to and removed from the pointer to the list's own address, and the entities added, removed and changed. A file whose payload is byte-identical to the previous one is reported as `payload: unchanged`. A body that is not a list of trusted entities is reported as `file: not a list of trusted entities`.

The `nightly` workflow runs at 04:41, 10:41, 16:41 and 22:41 UTC. It commits `state.json`, `checks.jsonl` and any new file under `archive/` every run, with the summary line as the commit message.

The `chains` workflow runs at 05:11 UTC. It runs the unit tests and `chains.py`, then commits `chains.json` with `<date>: chains recorded` as the commit message. It shares the `nightly` concurrency group, so one of the two workflows runs at a time.

## Signing certificate

ETSI TS 119 602 V1.1.1 clause 6.3.13 defines a pointer to another list as the address of that list and one or more digital identities "all representing the issuer of the LoTE pointed to". "One of such digital identities shall allow successful authentication of the pointed-to list before its use." Annexes D, E, F, G and I require the PID, wallet, WRPAC, WRPRC, and registrars and registers lists each to contain a pointer to itself. Annex H requires the pointer to be absent from the Pub-EAA list.

The check compares the signing certificate of a new list file with the certificates in the previous file's pointer to the list's own address. A certificate that is absent from them is reported on the `list-change` issue.

## Status

You should not rely on this code.

- Of the acceptance host only the WRPRC list is checked.
- A list published at an address the dashboard API does not name is not seen.
- The signature of a list file is not verified.
