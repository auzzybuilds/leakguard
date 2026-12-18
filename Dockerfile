FROM golang:1.23-alpine AS build

WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/leakguard ./cmd/leakguard

FROM scratch

COPY --from=build /out/leakguard /leakguard
USER 65532:65532
WORKDIR /workspace
ENTRYPOINT ["/leakguard"]
CMD ["scan", "."]
