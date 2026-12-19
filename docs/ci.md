# CI gate: exit codes, SARIF, and the GitHub Action

`sharkpipe summary` doubles as a CI gate. Given a capture file it prints a
summary (text, JSON, or SARIF 2.1.0) and exits with a machine-readable code so
a pipeline can fail on findings it cares about.

## Exit-code contract

`sharkpipe summary FILE --format <FORMAT> --fail-on-severity <SEV> --fail-on <CATS>`

| Exit code | Meaning |
|---|---|
| `0` | No matching findings (also: no `--fail-on-*` gate was given) |
| `2` | At least one finding matched a `--fail-on-severity` or `--fail-on` gate |
| `1` | Configuration / usage error: unknown `--format`, invalid severity, unknown category, unreadable capture |

The requested output is always printed to stdout before the exit code is
applied — a run that exits `2` still produces the full text summary, JSON, or
SARIF document. Human diagnostics go to stderr only, so stdout stays clean for
piping. All flags are validated before the capture is opened.

## Options

- `--format <FORMAT>`: `text` (default), `json`, or `sarif` (case-insensitive).
  When only `--fail-on-*` is given, `--format` defaults to `text`.
  `text` and `json` print exactly what plain `summary` / `summary --json` print.
- `--fail-on-severity <SEV>`: exit `2` if any finding is at or above this
  severity. Ladder: `info` < `low` < `medium` < `high` (`high` is reserved —
  no current rule emits it, so it always passes on today's rule set).
- `--fail-on <CATS>`: comma-separated finding categories; exit `2` if any
  finding's category is in the list (case-insensitive).

Finding categories (16):

`tcp_retransmission`, `tcp_dup_ack`, `tcp_out_of_order`, `tcp_zero_window`,
`tcp_rst`, `dns_nxdomain`, `dns_servfail`, `tls_deprecated_version`,
`tls_no_sni`, `http_cleartext`, `smtp_cleartext`, `mqtt_cleartext`,
`http_basic_auth`, `icmp_unreachable`, `checksum_bad`, `truncated_capture`

### CLI examples

```bash
# Fail if any medium-or-higher finding is present (text output)
sharkpipe summary capture.pcapng --fail-on-severity medium

# Fail on specific categories, JSON output
sharkpipe summary capture.pcapng --format json --fail-on tcp_zero_window,http_basic_auth

# Emit SARIF for code scanning (no gate -> always exit 0)
sharkpipe summary capture.pcapng --format sarif > sharkpipe.sarif

# SARIF plus a gate
sharkpipe summary capture.pcapng --format sarif --fail-on-severity low > sharkpipe.sarif
```

## SARIF 2.1.0 output

`--format sarif` writes one deterministic SARIF 2.1.0 document to stdout (no
timestamps, stable ordering) accepted by GitHub code scanning:

- `tool.driver.name = "sharkpipe"`, `version` from the binary.
- `tool.driver.rules`: one rule per finding category (all 16), with
  `shortDescription.text` and `defaultConfiguration.level`.
- `results`: one result per finding — `ruleId` = category,
  `message.text` = `"<title>: <detail>"`,
  `locations[0].physicalLocation.artifactLocation.uri` = the `FILE` argument as
  given (pass a repo-relative path so code scanning maps it to your repo),
  and `properties` = `{ "severity": "<info|low|medium|high>", "frames": [...] }`.

Level mapping: `high` → `error`, `medium` → `warning`, `low` / `info` → `note`.

```json
{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "sharkpipe",
          "informationUri": "https://github.com/therain2020/sharkpipe",
          "version": "0.6.0",
          "rules": [
            {
              "id": "tcp_zero_window",
              "name": "tcp_zero_window",
              "shortDescription": { "text": "TCP zero window advertised" },
              "defaultConfiguration": { "level": "warning" }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "tcp_zero_window",
          "level": "warning",
          "message": { "text": "TCP zero window advertised: 4 zero-window segment(s)" },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "captures/demo.pcapng" }
              }
            }
          ],
          "properties": { "severity": "medium", "frames": [9, 35, 60, 85] }
        }
      ]
    }
  ]
}
```

## GitHub Action

The repository root ships a composite action in `action.yml` (Linux runners:
it downloads the `sharkpipe-v<version>-linux-x86_64.tar.gz` release asset,
verifies it against `SHA256SUMS.txt`, runs `sharkpipe summary --format sarif`,
tees the report to `sarif-file`, and propagates exit codes 0/2/1).

```yaml
name: Packet gate

on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # required by upload-sarif

jobs:
  sharkpipe:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: sharkpipe CI gate
        id: sharkpipe
        uses: therain2020/sharkpipe@v0.6.0
        with:
          path: tests/captures/demo.pcapng
          fail-on-severity: medium
          # fail-on: tcp_zero_window,http_basic_auth
          sarif-file: sharkpipe.sarif
          # version: v0.6.0  # optional; defaults to the action ref

      - name: Upload SARIF to code scanning
        if: always() && hashFiles('sharkpipe.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.sharkpipe.outputs.sarif-file }}
```

Inputs: `path` (required), `fail-on-severity`, `fail-on`, `sarif-file`
(default `sharkpipe.sarif`), `version` (defaults to the action ref, e.g.
`v0.6.0`). Output: `sarif-file`. The gate step exits with the same
`0`/`2`/`1` contract as the CLI, so a gate hit fails the job while the SARIF
report is still available to the upload step.
