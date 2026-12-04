// Command cataloggen renders the machine-readable attack catalog as Markdown.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type catalog struct {
	Version int      `json:"version"`
	Attacks []attack `json:"attacks"`
}

type attack struct {
	ID            string   `json:"id"`
	Title         string   `json:"title"`
	Layer         string   `json:"layer"`
	Status        string   `json:"status"`
	Severity      string   `json:"severity"`
	Tier          int      `json:"tier"`
	Preconditions []string `json:"preconditions"`
	Attack        string   `json:"attack"`
	Expected      string   `json:"expected"`
	Test          string   `json:"test"`
	Mitigation    []string `json:"mitigation"`
	References    []string `json:"references"`
}

func main() {
	data, err := os.ReadFile("docs/attack-catalog.json")
	if err != nil {
		fail(err)
	}
	var c catalog
	if err := json.Unmarshal(data, &c); err != nil {
		fail(err)
	}
	if err := os.WriteFile("docs/attack-matrix.md", []byte(matrix(c)), 0o644); err != nil {
		fail(err)
	}
	if err := os.WriteFile("docs/attack-catalog.md", []byte(details(c)), 0o644); err != nil {
		fail(err)
	}
	fmt.Printf("rendered %d attack entries\n", len(c.Attacks))
}

func matrix(c catalog) string {
	var b strings.Builder
	b.WriteString("# X25519 attack matrix\n\n")
	b.WriteString("Generated from `docs/attack-catalog.json` by `cmd/cataloggen`. Do not edit by hand.\n\n")
	b.WriteString("| ID | Tier | Layer | Status | Severity | Title | Test |\n")
	b.WriteString("|---|---:|---|---|---|---|---|\n")
	for _, a := range c.Attacks {
		test := a.Test
		if test == "" {
			test = "—"
		}
		fmt.Fprintf(&b, "| `%s` | %d | %s | %s | %s | %s | `%s` |\n",
			a.ID, a.Tier, a.Layer, a.Status, a.Severity, a.Title, test)
	}
	return b.String()
}

func details(c catalog) string {
	var b strings.Builder
	b.WriteString("# X25519 attack catalog\n\n")
	b.WriteString("Generated from `docs/attack-catalog.json` by `cmd/cataloggen`. Do not edit by hand.\n\n")
	b.WriteString("Status meanings: `proven` is a mathematical/regression result, `demonstrated` is a runnable PoC, `mitigated` is a negative test against a safe implementation, and `documented` is literature-only or diagnostic-only.\n\n")
	for _, a := range c.Attacks {
		fmt.Fprintf(&b, "## %s — %s\n\n", a.ID, a.Title)
		fmt.Fprintf(&b, "- **Layer:** %s\n- **Status:** %s\n- **Severity:** %s\n- **Tier:** %d\n", a.Layer, a.Status, a.Severity, a.Tier)
		if a.Test != "" {
			fmt.Fprintf(&b, "- **Test:** `%s`\n", a.Test)
		}
		b.WriteString("\n**Preconditions**\n\n")
		for _, p := range a.Preconditions {
			fmt.Fprintf(&b, "- %s\n", p)
		}
		fmt.Fprintf(&b, "\n**Attack**\n\n%s\n\n", a.Attack)
		fmt.Fprintf(&b, "**Expected result**\n\n%s\n\n", a.Expected)
		b.WriteString("**Mitigation**\n\n")
		for _, m := range a.Mitigation {
			fmt.Fprintf(&b, "- %s\n", m)
		}
		b.WriteString("\n**References**\n\n")
		for _, r := range a.References {
			fmt.Fprintf(&b, "- %s\n", r)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "cataloggen:", err)
	os.Exit(1)
}
