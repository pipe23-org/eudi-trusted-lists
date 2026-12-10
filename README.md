# eudi-trusted-lists

A check, run four times a day, of the EUDI Wallet lists of trusted entities on the European Commission's eIDAS Dashboard, a daily record of the chain of each certificate in the lists, and a page of the lists by country. For each of the seven lists (wallet providers, PID providers, WRPAC providers, WRPRC providers, Pub-EAA providers, mDL providers, registrars and registers) on the production host and on the acceptance host the check records the dashboard's publication answer, the list address the dashboard names, and the HTTP status of that address. Each new list file is stored in the repository with the response headers of the request that fetched it. A change in any recorded value is reported as a comment on a GitHub issue. The repository is experimental and unstable.

## Usage

```
python3 check.py production
python3 check.py acceptance
python3 chains.py production
python3 page.py production site
python3 page.py acceptance site/test
python3 -m unittest discover -s tests
```

Each script takes the environment as its first argument, `production` for the production host or `acceptance` for the acceptance host, and reads and writes that environment's directory. `check.py` needs Python 3.11 or later and no packages. `chains.py` and `page.py` also need the `openssl` command. `page.py` writes `index.html` in the directory it is given, and `site/index.html` when it is given none. Output of the first run of `check.py`:

```
2026-11-23: WALLET changed, PID changed, WRPAC changed, PUB_EAA changed, MDL changed, REGISTRARS_REGISTERS changed
```

A second run with no change:

```
2026-11-23: unchanged
```

## Files

`production/` holds the files of the production host and `acceptance/` those of the acceptance host. Each of the two directories has:

- `state.json`: the last recorded values of each list. `published` is the HTTP status and body of `checkIfListIsPublished`. `address` is the HTTP status and `url` of the dashboard's hyperlink for the list. `list` is the HTTP status of that address, followed by the byte length and SHA-256 of the body when the status is 200.
- `checks.jsonl`: one line per run, with the UTC time, whether anything changed, and the recorded values.
- `archive/<list>/<time>-<file name>`: a list file as received, stored when the status is 200 and the `list` value differs from the previous run's. `<time>` is the UTC time of the run and `<file name>` is the last segment of the list address.
- `archive/<list>/<time>-<file name>.headers`: the response headers of the request that fetched the file beside it, one `name: value` line per header, in the order received.
- `chains.json`: where each file read in the run came from, the pivot versions of the EU list of trusted lists, and one record per certificate of the newest stored file of each of the environment's lists and of the EU list of trusted lists. The certificates are the one that signed each list, the ones each list names in the pointer to its own address, and the ones of the lists' entries' services. `chains.py` rewrites the file each run. The file has:
  - `format`: `1`. A change in the meaning of a field increases it.
  - `recorded`: the UTC time of the run.
  - `sources.lists`: for each list with a stored file, the list address from `state.json`, the stored file's path in the repository, the list's sequence number and the SHA-256 of the file.
  - `sources.trusted_lists`: for each trusted list read in the run, by territory and `EU` for the EU list of trusted lists, its address, sequence number, issue time and the SHA-256 of the bytes fetched.
  - `sources.trusted_lists.EU.pivots`: one entry per pivot version the EU list of trusted lists names, with its address, sequence number, issue time, SHA-256, the SHA-256 of the certificate in its XML signature as `signed_by`, and the SHA-256 of each certificate of its pointer to the EU list as `may_sign`. A pivot that was not read has its address and a `reason`.
  - `certificates`: one record per certificate, keyed by SHA-256. A record has:
    - `type`: `organisation` or `natural person`.
    - `type_from`: `policy` when a certificate policy decided the type, `subject` when the subject's name attributes did.
    - `from`, `until`: the validity dates.
    - `policies`: the identifiers of the Certificate Policies extension, as dotted strings.
    - `signed`, `may_sign`, `listed`: the lists the certificate signed, the lists that name it in their pointer, and the lists whose entries hold it. `LOTL` is the EU list of trusted lists.
    - `entries`: one object per service of an entry that holds the certificate, with the list, the country, the organisation, the service and the service type.
    - `issuer`: the certificate at the CA Issuers address of the Authority Information Access extension.
    - `signature`: whether `openssl verify` accepts the signature under that issuer.
    - `list`: each service of the issuer's national trusted list that names the issuer certificate, with the sequence number and the issue time of that list and of the EU list of trusted lists.
    - `revocation`: the answer of the OCSP responder the certificate names, the address asked, the responder's This Update time, and the revocation time when the answer is `revoked`.
    - `subject`: the subject of an entry's certificate whose own policy identifier marks it as an organisation's.

The repository also has:

- `page/template.html`, `page/basemap.json`: the page's template and its map of country outlines, from Natural Earth. A page shows one environment's lists: a map with one tab per list, and a table of each list's entries in which an entry opens to its certificates, their chains and its addresses.
- `site/`: the pages as built. Git ignores it.
- `reports/<environment>/`: one Markdown file per changed list, written by `check.py` and not committed.
- The `list-change` issue: one comment per changed production list, from the `nightly` workflow.
- The `list-change-acceptance` issue: one comment per changed acceptance list, from the `nightly` workflow.

A comment names each recorded value that changed, then the contents of a new list file. For the first file stored for a list it states the sequence number, the issue time, the next update, the signing time and the signing certificate, with one line per trusted entity. For a later file it states each of those values that differs from the file stored before it, the certificates added to and removed from the pointer to the list's own address, and the entities added, removed and changed. A file whose payload is byte-identical to the previous one is reported as `payload: unchanged`. A body that is not a list of trusted entities is reported as `file: not a list of trusted entities`.

The `nightly` workflow runs at 04:41, 10:41, 16:41 and 22:41 UTC. It checks the production lists, then the acceptance lists, and commits both environments' `state.json`, `checks.jsonl` and any new file under `archive/` in one commit every run. The commit message is the production summary line, or the acceptance summary line prefixed with `acceptance` when only the acceptance lists changed.

After the checks the `nightly` workflow builds the production page at `site/index.html` and the acceptance page at `site/test/index.html`, and deploys `site` to GitHub Pages while the repository variable `DEPLOY_PAGES` is `true`.

The `chains` workflow runs at 05:11 UTC. It runs the unit tests and `chains.py` for both environments, then commits both `chains.json` files with `<date>: chains recorded` as the commit message. The two workflows have one concurrency group, so one runs at a time.

## Signing certificate

ETSI TS 119 602 V1.1.1 clause 6.3.13 defines a pointer to another list as the address of that list and one or more digital identities "all representing the issuer of the LoTE pointed to". "One of such digital identities shall allow successful authentication of the pointed-to list before its use." Annexes D, E, F, G and I require the PID, wallet, WRPAC, WRPRC, and registrars and registers lists each to contain a pointer to itself. Annex H requires the pointer to be absent from the Pub-EAA list.

The check compares the signing certificate of a new list file with the certificates in the previous file's pointer to the list's own address. A certificate that is absent from them is named in the change comment.

## Status

You should not rely on this code.

- A list published at an address the dashboard API does not name is not seen.
- The signatures of a list file, of a trusted list and of an OCSP answer are not verified.

## License

Apache-2.0
