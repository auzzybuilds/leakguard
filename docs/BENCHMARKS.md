# Benchmarks

All numbers below were measured on 2026-12-18 on the development machine.
Nothing is estimated.

## Environment

| Item | Value |
| --- | --- |
| OS / arch | Linux x86_64 |
| CPU | AMD Ryzen 7 3800X 8-Core Processor (2 vCPU reported inside the VM) |
| Go | go1.23.6 linux/amd64 |
| Binary | `go build -o bin/leakguard ./cmd/leakguard` |
| Corpus | 400 files, 10,023,573 bytes, in `/tmp/lg-corpus` |

## Corpus

Generated deterministically with the repository's own generator:

```bash
go build -o bin/corpusgen ./cmd/corpusgen
./bin/corpusgen -out /tmp/lg-corpus -files 400 -size 25000 -seed 1
# wrote 400 files, 10023573 bytes to /tmp/lg-corpus
```

The corpus is code-like noise with seeded findings: 20 files contain a
synthetic GitHub token and a synthetic AWS key pair; 8 files contain a 32-char
high-entropy value. Total expected: 48 findings (40 critical, 8 low). Values
are assembled at runtime by the generator; the repository stores no complete
key literals.

## End-to-end CLI runs

Command shape:

```bash
./bin/leakguard scan /tmp/lg-corpus [flags]
```

Wall-clock time from Python `time.perf_counter()` around the subprocess,
including process start, file walk and output. Three runs each, median
reported.

| Mode | Runs (s) | Median (s) | Throughput | Files/s | Findings |
| --- | --- | ---: | ---: | ---: | --- |
| default (`text` output) | 0.480, 0.451, 0.432 | **0.451** | **22.2 MB/s** | 886 | 48 (40 critical, 8 low) |
| `--no-entropy` | 0.129, 0.134, 0.135 | **0.134** | **75.1 MB/s** | 2,995 | 40 (40 critical) |
| `--format json` | 0.399, 0.416, 0.396 | **0.399** | **25.1 MB/s** | 1,003 | 48 (40 critical, 8 low) |

Summary line printed to stderr for the default run:

```text
leakguard: 400 files scanned (10023573 bytes), 0 skipped; 48 findings (critical 40, high 0, medium 0, low 8)
```

## In-process Go benchmarks

```bash
go test ./internal/scan -run '^$' -bench . -benchmem -benchtime=1s -cpu=1
```

Raw output:

```text
goos: linux
goarch: amd64
pkg: github.com/auzzybuilds/leakguard/internal/scan
cpu: AMD Ryzen 7 3800X 8-Core Processor             
BenchmarkScanDataClean          	    1321	    967700 ns/op	  21.69 MB/s	   34049 B/op	       3 allocs/op
BenchmarkScanDataNoEntropy      	    8718	    137495 ns/op	 152.68 MB/s	   35200 B/op	       4 allocs/op
BenchmarkGenericHighEntropyRule 	    6460	    220838 ns/op	   10624 B/op	       3 allocs/op
PASS
ok  	github.com/auzzybuilds/leakguard/internal/scan	4.966s
```

- `BenchmarkScanDataClean` scans a 21 KB in-memory buffer with all rules,
  including the high-entropy scanner: about 0.97 ms per 21 KB.
- `BenchmarkScanDataNoEntropy` removes the entropy-gated rules: about 0.14 ms,
  roughly 7x faster, which shows where the remaining CPU time goes.
- `BenchmarkGenericHighEntropyRule` measures a shorter buffer with the full
  rule set; it is retained as a regression check for the linear scanner.

## Scanning leakguard itself

```text
$ ./bin/leakguard scan .
leakguard: 32 files scanned (103263 bytes), 3 skipped; 0 findings (critical 0, high 0, medium 0, low 0)

$ ./bin/leakguard git
leakguard: 0 files scanned (0 bytes), 0 skipped (6 commits); 0 findings (critical 0, high 0, medium 0, low 0)
```

Test fixtures that intentionally contain synthetic credentials are assembled
from fragments at runtime and marked with inline `leakguard:ignore` comments.
The repository scan is part of CI, so a real secret committed by accident will
fail the build.

## What changed after profiling

The first implementation ran all eleven regexps on every line. That scanned
the 10 MB corpus in 3.35 s (3.0 MB/s). CPU profiling showed the regexp engine
dominated. Two changes brought the default run down to 0.45 s:

1. Case-insensitive keyword prefilters for rules with fixed tokens.
2. A linear byte scanner for high-entropy candidates instead of a regexp.

The `--no-entropy` number (0.134 s) is close to the I/O and allocation floor
for starting the process and reading 10 MB from disk in this environment.

## Reproduce

```bash
git clone https://github.com/auzzybuilds/leakguard.git
cd leakguard
make corpus         # builds, generates corpus, scans it
make bench          # Go microbenchmarks
make test           # 44 tests under the race detector
```
