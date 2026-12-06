# eudi-trusted-lists

A check, run four times a day, of the EUDI Wallet lists of trusted entities on the European Commission's production eIDAS Dashboard. For each of the six lists (wallet providers, PID providers, WRPAC providers, Pub-EAA providers, mDL providers, registrars and registers) it records the dashboard's publication answer, the list address the dashboard names, and the HTTP status of that address. Each new list file is stored in the repository. A change in any recorded value is reported as a comment on a GitHub issue. The repository is experimental and unstable.

## Usage

```
python3 check.py
python3 -m unittest discover -s tests
```

`check.py` needs Python 3.11 or later and no packages. Output of the first run:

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
- `reports/`: one Markdown file per changed list, written by `check.py` and not committed.
- The `list-change` issue: one comment per changed list, from the `nightly` workflow.

The `nightly` workflow runs at 04:41, 10:41, 16:41 and 22:41 UTC. It commits `state.json`, `checks.jsonl` and any new file under `archive/` every run, with the summary line as the commit message.

## Status

You should not rely on this code.

- Only the production host is checked.
- A list published at an address the dashboard API does not name is not seen.
