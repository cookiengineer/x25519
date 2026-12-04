package catalog_test

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

type catalog struct {
	Version int      `json:"version"`
	Attacks []attack `json:"attacks"`
}

type attack struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Layer    string `json:"layer"`
	Status   string `json:"status"`
	Severity string `json:"severity"`
	Tier     int    `json:"tier"`
	Test     string `json:"test"`
}

var idRE = regexp.MustCompile(`(X25519|P256)-[A-Z]+-[0-9]{3}`)
var e2eTestRE = regexp.MustCompile(`^TestE2E_([A-Z]+)_([0-9]{3})_`)
var e2eFileRE = regexp.MustCompile(`^(proto|impl|rng|fault|math|timing)_([0-9]{3})_test\.go$`)

// TestAttackCatalogCoverage verifies that the documentation catalog and the
// runnable tests cannot drift apart.
func TestAttackCatalogCoverage(t *testing.T) {
	data, err := os.ReadFile("../../docs/attack-catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var c catalog
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	if c.Version != 1 {
		t.Fatalf("unexpected catalog version %d", c.Version)
	}

	byID := make(map[string]attack)
	for _, a := range c.Attacks {
		if a.ID == "" || !idRE.MatchString(a.ID) {
			t.Errorf("invalid attack ID %q", a.ID)
		}
		if _, ok := byID[a.ID]; ok {
			t.Errorf("duplicate attack ID %q", a.ID)
		}
		byID[a.ID] = a
		switch a.Status {
		case "proven", "demonstrated", "mitigated", "documented":
		default:
			t.Errorf("%s: invalid status %q", a.ID, a.Status)
		}
		if a.Tier != 1 && a.Tier != 2 {
			t.Errorf("%s: invalid tier %d", a.ID, a.Tier)
		}
		if a.Status != "documented" && a.Test == "" {
			t.Errorf("%s: status %q requires a test", a.ID, a.Status)
		}
	}

	funcs := make(map[string]string)
	err = filepath.WalkDir("../..", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "testdata" || d.Name() == "docs" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Test") {
				continue
			}
			doc := ""
			if fn.Doc != nil {
				doc = fn.Doc.Text()
			}
			funcs[fn.Name.Name] = doc
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, a := range c.Attacks {
		if a.Test == "" {
			continue
		}
		doc, ok := funcs[a.Test]
		if !ok {
			t.Errorf("%s: test %s does not exist", a.ID, a.Test)
			continue
		}
		if !strings.Contains(doc, a.ID) {
			t.Errorf("%s: test %s doc does not reference %s", a.ID, a.Test, a.ID)
		}
	}

	for name, doc := range funcs {
		matches := idRE.FindAllString(doc, -1)
		for _, id := range matches {
			if _, ok := byID[id]; !ok {
				t.Errorf("%s references %s, which is missing from the catalog", name, id)
			}
		}
	}

	// Every e2e catalog test must have a file named after its ID suffix.
	for _, a := range c.Attacks {
		m := e2eTestRE.FindStringSubmatch(a.Test)
		if m == nil {
			continue
		}
		layer := strings.ToLower(m[1])
		if layer == "side" {
			layer = "timing"
		}
		want := fmt.Sprintf("../../e2e-tests/%s_%s_test.go", layer, m[2])
		if _, err := os.Stat(want); err != nil {
			t.Errorf("%s: test %s should live in %s", a.ID, a.Test, want)
		}
	}

	// Every e2e test file must map back to a catalog ID.
	entries, err := os.ReadDir("../../e2e-tests")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		m := e2eFileRE.FindStringSubmatch(entry.Name())
		if m == nil {
			continue
		}
		layer := strings.ToUpper(m[1])
		if layer == "TIMING" {
			layer = "SIDE"
		}
		id := "X25519-" + layer + "-" + m[2]
		if _, ok := byID[id]; !ok {
			t.Errorf("e2e file %s maps to missing catalog entry %s", entry.Name(), id)
		}
	}

	// The generated docs must contain every catalog ID. This catches a stale
	// docs/ directory after editing attack-catalog.json.
	for _, file := range []string{"../../docs/attack-matrix.md", "../../docs/attack-catalog.md"} {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range c.Attacks {
			if !strings.Contains(string(body), a.ID) {
				t.Errorf("%s is missing %s; run `make docs`", file, a.ID)
			}
		}
	}
}
