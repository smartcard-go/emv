.PHONY: build test vet fmt

build:
	CGO_ENABLED=0 go build ./cmd/emv

test:
	go test -race -count=1 ./...

vet:
	CGO_ENABLED=0 GOOS=linux go vet ./...
	CGO_ENABLED=0 GOOS=darwin go vet ./...
	CGO_ENABLED=0 GOOS=windows go vet ./...

fmt:
	gofmt -w .
