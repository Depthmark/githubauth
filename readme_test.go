package githubauth_test

import (
	"os"
	"strings"
	"testing"
)

// TestREADME_ExampleIsExampleTest fails when the README's Go example drifts
// from Example, the code `go test` runs.
func TestREADME_ExampleIsExampleTest(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatalf("reading README.md: %v", err)
	}
	source, err := os.ReadFile("example_test.go")
	if err != nil {
		t.Fatalf("reading example_test.go: %v", err)
	}

	_, rest, ok := strings.Cut(string(readme), "```go\n")
	if !ok {
		t.Fatal("README.md has no ```go block")
	}
	block, _, ok := strings.Cut(rest, "```")
	if !ok {
		t.Fatal("README.md's ```go block is not closed")
	}

	// The README drops the function's indentation; put it back.
	lines := strings.Split(strings.TrimRight(block, "\n"), "\n")
	for i, line := range lines {
		if line != "" {
			lines[i] = "\t" + line
		}
	}
	if indented := strings.Join(lines, "\n") + "\n"; !strings.Contains(string(source), indented) {
		t.Fatalf("README.md's example is not in Example in example_test.go; copy the body from pemBytes to Println:\n%s", block)
	}
}
