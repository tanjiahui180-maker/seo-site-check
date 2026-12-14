# Contributing

Thanks for your interest. This project stays deliberately small:

- **Standard library only.** No third-party runtime dependencies — the tool
  must run anywhere Python 3.9+ runs.
- **Checks must be verifiable by hand.** Every check should correspond to
  something a site owner can confirm in view-source or with `curl`.
- **Tests first for new checks.** Add an offline test in `tests/` using
  `audit_html` so CI never needs the network.

## Running tests

```bash
python3 -m unittest discover -s tests -v
```

## Reporting issues

Please include the URL shape (no private staging URLs needed — a minimal
HTML snippet that reproduces the problem is even better), the command you
ran, and the output you got vs. expected.
