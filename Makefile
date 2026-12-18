.PHONY: build test vet fmt bench scan corpus docker clean

build:
	go build -o bin/leakguard ./cmd/leakguard
	go build -o bin/corpusgen ./cmd/corpusgen

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

bench:
	go test ./internal/scan -run '^$$' -bench . -benchmem -benchtime=1s

scan: build
	./bin/leakguard scan .

corpus: build
	./bin/corpusgen -out /tmp/leakguard-corpus -files 400 -size 25000 -seed 1
	./bin/leakguard scan /tmp/leakguard-corpus

docker:
	docker build -t leakguard:local .
	docker run --rm -v "$(CURDIR)":/workspace:ro leakguard:local scan .

clean:
	rm -rf bin dist /tmp/leakguard-corpus
