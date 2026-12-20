# leakguard

[![CI](https://github.com/verkstaddev/leakguard/actions/workflows/ci.yml/badge.svg)](https://github.com/verkstaddev/leakguard/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.23-00ADD8?logo=go&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-blue.svg)

**leakguard is a fast, dependency-free secret scanner for source trees and git history.** It ships as one static Go binary, redacts every match, supports JSON and SARIF 2.1.0 for code-scanning pipelines, and keeps known findings out of the way with fingerprinted baselines. It has 11 built-in detectors, 44 tests under the race detector, and runs on this repository in CI.

```text
$ leakguard scan .
src/config.go:12:16  CRITICAL  github-token                  ghp_***r8 (len=40)
src/payments.go:7:21  CRITICAL  stripe-live-key               sk_l***dc (len=32)
infra/prod.tfvars:4:1 LOW       generic-high-entropy          Zx9Q***Gu (len=32)
leakguard: 214 files scanned (1834221 bytes), 3 skipped; 3 findings (critical 2, high 0, medium 0, low 1)
$ echo $?
1
```

## Why it exists

Secrets reach git in predictable ways: a debug token pasted into a config file, a `.env` that was never ignored, a key that was removed in a later commit but is still in history. Hosted scanners are useful, but local and CI checks catch problems before the push and work without sending repository contents anywhere. `leakguard` is deliberately small: standard library only, deterministic rules, no network calls, no account.

## Architecture

```mermaid
flowchart LR
    subgraph input[Inputs]
        P[Paths / stdin]
        G[git history]
    end
    P --> W[Walk files]
    W --> S[Skip rules<br>binary, >2 MB, ignored]
    S --> L[Line scanner]
    G --> GP[git log -p parser<br>added lines only]
    GP --> L
    L --> K[Keyword prefilters]
    K --> R[Regex detectors<br>AWS, GitHub, Stripe, Slack, Google, JWT, PEM]
    L --> H[Linear high-entropy scan]
    R --> E[Entropy + placeholder gates]
    H --> E
    E --> F[Finding<br>redacted preview + SHA-256 fingerprint]
    F --> O[text / JSON / SARIF 2.1.0]
    F --> B[Baseline file]
```

- `cmd/leakguard` — CLI: `scan`, `git`, `baseline`, `rules`, `version`.
- `internal/rules` — detector definitions, Shannon entropy, placeholder filter.
- `internal/scan` — file walker, redaction, fingerprinting, git history parser.
- `internal/ignore` — `.leakguardignore` glob matcher.
- `internal/output` — text, JSON and SARIF renderers.
- `internal/baseline` — baseline load, save and filter.
- `cmd/corpusgen` — deterministic corpus generator used for benchmarks.

More detail: [docs/DESIGN.md](docs/DESIGN.md), [docs/RULES.md](docs/RULES.md), [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Quick start

```bash
# Build and test locally (Go 1.23+)
go build -o bin/leakguard ./cmd/leakguard
go test -race -count=1 ./...

# Scan the current directory
./bin/leakguard scan .

# Scan another path with extra flags
./bin/leakguard scan ../my-service --min-severity high --format sarif --output results.sarif

# Scan added lines in git history
./bin/leakguard git --all

# Read a file from stdin
cat .env.example | ./bin/leakguard scan -
```

With Docker (read-only mount, non-root user):

```bash
docker build -t leakguard .
docker run --rm -v "$PWD":/workspace:ro leakguard scan .
```

Or with Compose:

```bash
docker compose run --rm leakguard
```

## Usage examples

### Baseline accepted findings

```bash
# Record current findings
./bin/leakguard baseline . --output .leakguard-baseline.json

# CI run: only new findings fail the build
./bin/leakguard scan . --baseline .leakguard-baseline.json
```

Fingerprints are `sha256(rule + path + secret)`, so moving code does not bring
old findings back, and changing the secret does.

### Ignore a specific file or directory

Create `.leakguardignore` in the repository root (or any subdirectory):

```gitignore
# fixtures contain synthetic credentials
testdata/
*.snap
```

Add `leakguard:ignore` to a single line to suppress that line, for example in
a unit test fixture.

### Use in GitHub Actions

```yaml
jobs:
  secret-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
      - uses: verkstaddev/leakguard@v1
        with:
          args: "--format sarif --output leakguard.sarif"
```

The composite action builds the CLI from the checked-out action and scans the
workspace. It requires Go on the runner (the `setup-go` step above). To scan git
history in CI, run `go run ./cmd/leakguard git --all` or build the binary.

## Rules

| Rule ID | Severity | Signal |
| --- | --- | --- |
| `aws-access-key-id` | critical | `AKIA` / `ASIA` access key ID |
| `aws-secret-access-key` | critical | AWS secret key assignment, 40 chars, entropy >= 3.5 |
| `github-token` | critical | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` tokens |
| `github-fine-grained-token` | critical | `github_pat_` tokens |
| `slack-token` | high | `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-` tokens |
| `stripe-live-key` | critical | `sk_live_` / `rk_live_` keys |
| `google-api-key` | high | `AIza` keys |
| `private-key` | critical | PEM private key header |
| `jwt` | high | three-segment JSON Web Token |
| `generic-secret-assignment` | medium | sensitive key assigned a value, entropy >= 3.0 |
| `generic-high-entropy` | low | 24+ char base64url run, entropy >= 4.2 |

Full detail and suppression rules: [docs/RULES.md](docs/RULES.md). Run
`./bin/leakguard rules` for the live list.

## Output formats and exit codes

| Flag | Values | Notes |
| --- | --- | --- |
| `--format` | `text`, `json`, `sarif` | SARIF is 2.1.0 with rules, results, locations and `partialFingerprints` |
| `--output` | path | Write results to a file; summary still goes to stderr |
| `--min-severity` | `low`, `medium`, `high`, `critical` | Filter findings |
| `--baseline` | path | Skip fingerprints present in the baseline |
| `--no-entropy` | flag | Disable entropy-gated rules |
| `--max-file-size` | bytes | Default 2 MB |
| `git --all` | flag | Scan every ref instead of only the current branch |
| `git --since` | date | Limit history with git's `--since` syntax |

Exit codes: `0` clean, `1` findings, `2` usage or runtime error.

## Measured results

Measured on 2026-12-18 on a Linux x86_64 VM (2 vCPU AMD Ryzen 7 3800X, Go
1.23.6), corpus of 400 files and 10,023,573 bytes. Full raw output and method:
[docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Benchmark | Result |
| --- | --- |
| CLI default scan (`text`) | median **0.451 s**, **22.2 MB/s**, 886 files/s, 48 findings |
| CLI `--no-entropy` | median **0.134 s**, **75.1 MB/s**, 2,995 files/s |
| CLI JSON output | median **0.399 s**, 25.1 MB/s, 1,003 files/s |
| In-process clean scan (all rules, `-cpu=1`) | 0.97 ms per 21 KB buffer, 21.69 MB/s |
| In-process `--no-entropy` (`-cpu=1`) | 0.14 ms per 21 KB buffer, 152.68 MB/s |
| Scan of this repository | 32 files, 103,312 bytes, 0 findings |
| Test suite | 44 test functions, `go test -race -count=1 ./...` pass |

A first version ran every regexp on every line and managed 3.0 MB/s on the
same corpus. Keyword prefilters and a linear high-entropy scanner made it
about 7x faster.

## Testing

```bash
go test -race -count=1 ./...   # 44 tests
go vet ./...
gofmt -l .                     # must be empty
```

Tests cover each detector, redaction, entropy math, placeholder filtering,
inline ignores, nested `.leakguardignore` files, binary and size skipping,
baseline roundtrips, git history scanning on temporary repositories (including
a branch that is not checked out), JSON/SARIF shape, CLI exit codes, stdin
input, and a self-scan that keeps this repository free of real secrets.

## What I learned / tradeoffs

- **Regex alone is slow.** A profile showed Go's regexp engine dominating the
  scan. Cheap keyword checks before running a regexp, plus a hand-written
  linear pass for high-entropy runs, changed the throughput by roughly 7x
  without changing results.
- **Redaction must be the default.** Findings end up in CI logs and issue
  trackers. Showing a short prefix and suffix with the length keeps enough
  context to find the line while avoiding a second leak.
- **Fingerprints should ignore line numbers.** Baselines fail in practice when
  they are tied to a line, because unrelated edits shift everything. Hashing
  the rule, path and secret value makes baselines stable.
- **False positives are a feature tradeoff.** The generic rules catch things a
  fixed rule list misses, but they need an entropy gate, a placeholder filter
  and an easy ignore mechanism. Dedicated rules come first so a known token is
  never downgraded to a generic finding.
- **Not a replacement for provider-side revocation.** A scanner tells you a
  secret is present. Rotating the credential is still the first response.

## Limitations

- No network verification of credentials; findings are pattern-based.
- Git history scan inspects added lines from `git log -p`, so it depends on the
  git binary and follows git's diff behavior for merges.
- Single-threaded scanning and an in-memory per-file read (capped at 2 MB by
  default).
- No config file; use flags, `.leakguardignore`, inline markers and a baseline.
- File names with newlines or unusual quoting can appear escaped in output.

## License

MIT — see [LICENSE](LICENSE).
