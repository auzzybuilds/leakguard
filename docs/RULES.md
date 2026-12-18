# Rules

`leakguard rules` prints this list at runtime. Rules run in order and a match
that covers the same span as an earlier match is reported once, so a GitHub
token assigned to a variable is reported as `github-token`, not also as
`generic-secret-assignment` or `generic-high-entropy`.

| ID | Severity | What it matches | Gate |
| --- | --- | --- | --- |
| `aws-access-key-id` | critical | `AKIA` or `ASIA` followed by 16 uppercase letters or digits | none |
| `aws-secret-access-key` | critical | `aws_secret_access_key = <40-char value>` or similar | value entropy >= 3.5 |
| `github-token` | critical | `ghp_`, `gho_`, `ghu_`, `ghs_` or `ghr_` plus 36+ alphanumeric chars | none |
| `github-fine-grained-token` | critical | `github_pat_` plus 20+ letters, digits or underscores | none |
| `slack-token` | high | `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-` or `xoxs-` tokens | none |
| `stripe-live-key` | high (reported critical) | `sk_live_` or `rk_live_` plus 16+ alphanumeric chars | none |
| `google-api-key` | high | `AIza` plus 35 URL-safe chars | none |
| `private-key` | critical | `-----BEGIN ... PRIVATE KEY-----` PEM header | none |
| `jwt` | high | three base64url segments starting with `eyJ` | none |
| `generic-secret-assignment` | medium | password/secret/token/api_key style assignment | value length >= 8, entropy >= 3.0 |
| `generic-high-entropy` | low | any 24+ char base64url-like run | letter + digit, entropy >= 4.2 |

## Example matches (redacted placeholders)

These are patterns, not real credentials:

- `ghp_` followed by 36 letters and digits, for example the literal prefix
  `ghp_` in a source file wherever a token would appear.
- `AKIA` followed by 16 characters, such as a 20-character string starting with
  `AKIA`.
- A line shaped like `password = "<value>"` where `<value>` is at least 8
  characters and has at least 3 bits per character of Shannon entropy.
- A PEM block header alone is enough to trigger `private-key`, even if the body
  is truncated.

## Suppressing findings

- Inline: add `leakguard:ignore` anywhere on the same line. The whole line is
  skipped, so this is intended for test fixtures and documentation examples.
- Directory or file: add a `.leakguardignore` file in the repository root or in
  a subdirectory. Patterns use a small glob dialect: `*`, `**`, `?`, character
  classes, a leading `/` to anchor at the ignore file's directory, a trailing
  `/` for directories, and a leading `!` to re-include a path.
- Baseline: `leakguard baseline . --output .leakguard-baseline.json` records a
  fingerprint for each current finding. Later runs with
  `--baseline .leakguard-baseline.json` skip those fingerprints. Fingerprints
  depend on rule, path and secret value, not on the line number, so moving code
  does not bring old findings back. Do not commit a baseline that hides a real
  production credential.

## Placeholder filter

Entropy-gated rules ignore values that look like documentation examples. A
value is skipped when it contains one of these markers (case-insensitive):
`example`, `changeme`, `placeholder`, `your_`, `your-`, `dummy`, `replace_me`,
`replace-me`, `redacted`, `fake`, `sample`, `test_`, `{{`, `}}`, `${`, `<`, `>`,
`***`, `xxxx`, `todo`, or when it uses two or fewer distinct characters.

The filter is intentionally simple. A real secret that contains the word
`test_` is still caught by dedicated rules such as `github-token`, because
those rules are not placeholder-aware. Dedicated rules only use the
placeholder filter when entropy gating is also present (`aws-secret-access-key`).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No findings (or everything was suppressed by the baseline) |
| 1 | One or more findings |
| 2 | Usage error, unreadable path, bad baseline, or `git log` failure |
