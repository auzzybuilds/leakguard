# Design

## Goals

1. Find common credential leaks in source files and git history without
   sending any data anywhere. The tool is a single static binary with zero
   third-party Go dependencies.
2. Never echo a secret in full. Output is always redacted unless you look at
   the source file itself.
3. Be predictable in CI: exit code 0 only when nothing is found, stable
   fingerprints for baselines, machine-readable JSON and SARIF 2.1.0.
4. Stay fast enough to run on every commit.

## Pipeline

```mermaid
flowchart LR
    A[Paths or stdin] --> B[Ignore filter<br>.leakguardignore]
    A --> C[File walk]
    C --> D{Gates}
    D -->|binary| X[Skip]
    D -->|over max size| X
    D -->|directory in skip list| X
    D --> E[Line scanner]
    E --> F[Keyword prefilter]
    F --> G[Regex rule]
    E --> H[Linear high-entropy scan]
    G --> I[Entropy + placeholder gates]
    H --> I
    I --> J[Finding<br>redacted + fingerprint]
    J --> K[Text / JSON / SARIF]
    A --> L[git log -p parser]
    L --> E
```

### File walk

Directories are walked with `filepath.WalkDir`. These directories are always
skipped: `.git`, `node_modules`, `vendor`, `.venv`, `venv`, `__pycache__`,
`.hg`, `.svn`. Symlinks are not followed. A file is skipped when it is larger
than `--max-file-size` (2 MB by default), when its first 8 KB contain a NUL
byte, or when an ignore rule matches it.

`.leakguardignore` files are loaded when their directory is entered, so a rule
in `backend/.leakguardignore` applies only below `backend/`. Patterns support
`*`, `**`, `?`, character classes, a leading `/` to anchor, a trailing `/` for
directories, and a leading `!` to re-include. A pattern that matches a parent
directory ignores everything below it.

### Line scanner

Each line is checked once against every rule whose severity passes
`--min-severity`.

- **Keyword prefilter.** Rules with fixed tokens (for example `ghp_`, `AKIA`,
  `PRIVATE KEY`) only run their regexp when the lowercased line contains one of
  the rule keywords. This removed most of the regexp work on ordinary code.
- **Generic assignment rule.** Looks for sensitive key names followed by `=`
  or `:` and a value, then applies an entropy gate and the placeholder filter.
- **High-entropy scanner.** The `generic-high-entropy` rule does not use its
  regexp at scan time. A single linear pass over the line finds runs of
  base64url characters of 24 or more characters, then applies the letter+digit
  check, entropy gate and placeholder filter. This is the largest single
  performance win: scanning 10 MB of source dropped from about 3.3 s to 0.45 s
  on the benchmark machine.
- **Deduplication.** Findings are deduplicated by line/column/end offset. Since
  specific rules run before generic ones, a GitHub token is reported only as
  `github-token`.

### Redaction and fingerprints

`Redact` shows at most the first 4 and last 2 characters plus the original
length. Values of 10 characters or fewer show at most the first 2 characters.
Short values show only a length. The full secret stays in memory and is never
written to output or logs.

Fingerprints are `sha256(ruleID + NUL + path + NUL + secret)[:16 bytes]` in hex.
They are used by baselines and SARIF `partialFingerprints`. Because the line
number is not part of the hash, moving code does not create a new finding.
Because the secret is part of the hash, changing the secret does.

### Git history scan

`leakguard git` runs `git log -p --no-color --unified=0 --format=...` and
parses added lines (`+` lines, skipping `+++` headers). It tracks the current
file from `+++ b/<path>` headers and the new line number from hunk headers.
This avoids reading packfiles directly and works with every git feature
(merges, renames, shallow clones) that `git log` supports. Consequences:

- Only added lines are scanned. A secret that already existed and was never
  added inside the scanned range is not reported.
- Merges are shown by `git log` according to git's diff rules; use `--all` to
  cover every ref.
- The secret stays in git history even after deletion, which is why scanning
  history is useful.

### Output formats

- **text**: one line per finding, redacted, with optional short commit.
- **json**: stable schema with `version`, `findings`, `summary.bySeverity`.
- **sarif**: SARIF 2.1.0 with all built-in rule definitions, result levels
  (`error` for critical/high, `warning` for medium, `note` for low), locations,
  and `partialFingerprints`.

Summary lines go to stderr so stdout stays machine-readable.

## Tradeoffs and limits

- **Regex plus entropy is not verification.** `leakguard` does not call cloud
  providers to check whether a key is live. That would leak the key to a third
  party and need network access. Expect some false positives from the generic
  rules; tune with `--min-severity`, baselines and inline ignores.
- **Redaction is a guard, not a guarantee.** A very short secret can still be
  identified from its context. The tool never prints the full value, but the
  source repository itself still contains it.
- **Git parsing is text based.** File names with newlines or unusual quoting may
  show up escaped; binary diffs are skipped by git itself.
- **No config file.** Flags, `.leakguardignore`, inline comments and a baseline
  file cover the common cases. A TOML/YAML config would be easy to add but was
  not needed.
- **Single-threaded scan.** The scan is sequential. On the benchmark corpus
  it is already faster than the filesystem read path for typical repos; a
  worker pool would add complexity and nondeterministic ordering.
- **Rule coverage is finite.** This is a curated list, not every provider on the
  internet. `docs/RULES.md` is the source of truth.
