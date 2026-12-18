// Command corpusgen writes a deterministic mixed text corpus for benchmarks.
// It seeds a small number of synthetic findings so precision can be checked.
// Seeded values are assembled from fragments at runtime; the repository never
// stores a complete key literal.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	out := flag.String("out", "bench-corpus", "output directory")
	files := flag.Int("files", 400, "number of files")
	size := flag.Int("size", 25000, "approximate bytes per file")
	seed := flag.Int64("seed", 1, "random seed")
	flag.Parse()

	rng := rand.New(rand.NewSource(*seed))
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	// Build synthetic findings from fragments so no literal key exists here.
	tokenPrefix := "gh" + "p_"
	tokenBody := deterministicToken(rng, 36)
	fakeToken := tokenPrefix + tokenBody
	awsPrefix := "AK" + "IA"
	fakeAWS := awsPrefix + deterministicUpper(rng, 16)
	highEntropy := deterministicMixed(rng, 32)

	words := []string{
		"func", "return", "package", "import", "const", "struct", "interface", "error",
		"request", "response", "handler", "context", "timeout", "server", "client",
		"config", "database", "query", "index", "cache", "buffer", "stream", "worker",
		"queue", "retry", "backoff", "logger", "metric", "trace", "deploy", "build",
	}

	totalBytes := int64(0)
	for i := 0; i < *files; i++ {
		var b strings.Builder
		for b.Len() < *size {
			switch rng.Intn(40) {
			case 0:
				fmt.Fprintf(&b, "// TODO: review line %d in module %d\n", b.Len(), i)
			case 1:
				fmt.Fprintf(&b, "var hash = \"%s\"\n", deterministicHex(rng, 16))
			case 2:
				fmt.Fprintf(&b, "if err != nil { return fmt.Errorf(\"failed: %%w\", err) }\n")
			default:
				var parts []string
				for j := 0; j < 8+rng.Intn(10); j++ {
					parts = append(parts, words[rng.Intn(len(words))])
				}
				fmt.Fprintf(&b, "%s = %s(%s)\n", words[rng.Intn(len(words))], words[rng.Intn(len(words))], strings.Join(parts, ", "))
			}
		}
		// Seed findings roughly every 20th file.
		if i%20 == 0 {
			fmt.Fprintf(&b, "\nconst leakedToken = %q\n", fakeToken)
			fmt.Fprintf(&b, "aws_access_key_id = %q\n", fakeAWS)
		}
		if i%50 == 0 {
			fmt.Fprintf(&b, "session_value = %q\n", highEntropy)
		}
		dir := filepath.Join(*out, fmt.Sprintf("pkg%02d", i%25))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		name := filepath.Join(dir, fmt.Sprintf("file%03d.go", i))
		data := []byte(b.String())
		if err := os.WriteFile(name, data, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		totalBytes += int64(len(data))
	}
	fmt.Printf("wrote %d files, %d bytes to %s\n", *files, totalBytes, *out)
}

func deterministicToken(rng *rand.Rand, n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" // leakguard:ignore
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rng.Intn(len(alphabet))]
	}
	return string(b)
}

func deterministicUpper(rng *rand.Rand, n int) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" // leakguard:ignore
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rng.Intn(len(alphabet))]
	}
	return string(b)
}

func deterministicHex(rng *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Intn(256))
	}
	return hex.EncodeToString(b)
}

func deterministicMixed(rng *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Intn(256))
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
