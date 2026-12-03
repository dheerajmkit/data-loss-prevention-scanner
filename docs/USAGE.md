# Usage

## Scanning

```bash
python3 run.py file.txt
python3 run.py src/ --json        # machine-readable output
python3 run.py . --include py,txt # only .py and .txt files
python3 run.py . --exclude log    # skip .log files
```

## Patterns

| Pattern | Severity | Notes |
|---|---|---|
| ssn | HIGH | `\d{3}-\d{2}-\d{4}` |
| credit_card | HIGH | 13–19 digits, must pass the Luhn checksum |
| aws_access_key | HIGH | `AKIA` + 16 chars |
| iban | MEDIUM | country code + check digits + account |
| generic_secret | MEDIUM | `api_key` / `secret` / `password` assignments |
| email | LOW | PII — email addresses |

## Allowlists

```bash
python3 run.py src/ --allowlist allowlist.txt
```

One regex per line; `#` starts a comment. Matches on known-safe
values (test data, example fixtures) are suppressed. Raw values are
never written to output — findings are always masked, keeping only
the last four characters.

## Exit codes

`2` = usage error or unreadable path, `1` = at least one
high-severity match, `0` = no high-severity matches.

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```
