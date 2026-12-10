OSES := darwin linux windows

.PHONY: vet test cover lint tidy

vet:
	@for os in $(OSES); do GOOS=$$os go vet ./... || exit 1; done

test:
	go test -count=1 -race ./...

cover:
	go test -cover ./...

lint:
	golangci-lint run ./...

tidy:
	go mod tidy
