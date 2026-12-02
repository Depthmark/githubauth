.PHONY: build test test-race lint vuln-check tidy-check ci

# Pinned so a local run and CI check against the same scanner.
GOVULNCHECK_VERSION ?= v1.10.0

# Every Go module in the repository: the root, and each vault signer in a
# directory of its own with its own go.mod, such as azure.
MODULES := . $(patsubst %/go.mod,%,$(wildcard */go.mod))

# in-each runs a command in every module and stops at the first failure.
in-each = set -e; for m in $(MODULES); do echo "== $$m"; (cd $$m && $(1)); done

build:
	@$(call in-each,go build ./...)

test:
	@$(call in-each,go test ./...)

test-race:
	@$(call in-each,go test -race ./...)

lint:
	@$(call in-each,golangci-lint run ./...)

vuln-check:
	@$(call in-each,go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...)

# "--" keeps git from failing on a go.sum that does not exist: the root
# module has no dependencies, so it has none.
tidy-check:
	@$(call in-each,go mod tidy)
	git diff --exit-code -- $(foreach m,$(MODULES),$(m)/go.mod $(m)/go.sum)

ci: lint test-race vuln-check tidy-check build
