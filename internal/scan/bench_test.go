package scan

import (
	"strings"
	"testing"
)

func benchmarkSample(lines int) []byte {
	var b strings.Builder
	words := []string{"request", "response", "handler", "context", "timeout", "server", "client", "config", "database", "query", "index", "cache", "buffer", "stream", "worker"}
	for i := 0; i < lines; i++ {
		b.WriteString(words[i%len(words)])
		b.WriteString(" = handler(")
		for j := 0; j < 8; j++ {
			if j > 0 {
				b.WriteString(", ")
			}
			b.WriteString(words[(i+j)%len(words)])
		}
		b.WriteString(")\n")
	}
	return []byte(b.String())
}

func BenchmarkScanDataClean(b *testing.B) {
	data := benchmarkSample(250) // about 25 KB
	opts := DefaultOptions()
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if fs := ScanData("bench.go", data, opts); len(fs) != 0 {
			b.Fatalf("clean data produced findings: %+v", fs)
		}
	}
}

func BenchmarkScanDataNoEntropy(b *testing.B) {
	data := benchmarkSample(250)
	opts := DefaultOptions()
	opts.NoEntropy = true
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ScanData("bench.go", data, opts)
	}
}

func BenchmarkGenericHighEntropyRule(b *testing.B) {
	data := benchmarkSample(50)
	opts := DefaultOptions()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ScanData("bench.go", data, opts)
	}
}
