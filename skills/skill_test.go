// Package skills holds the agent skill for this library and the test that
// keeps its recipe compiling.
package skills

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
)

var goBlock = regexp.MustCompile("(?s)```go\n(.*?)```")

// TestSkillRecipeCompiles builds the first Go block of the skill, so the
// code agents copy always compiles against the library as it is.
func TestSkillRecipeCompiles(t *testing.T) {
	t.Parallel()
	skill, err := os.ReadFile("tensile-auth/SKILL.md")
	if err != nil {
		t.Fatal(err)
	}
	m := goBlock.FindSubmatch(skill)
	if m == nil {
		t.Fatal("SKILL.md has no Go block")
	}
	dir := filepath.Join("tensile-auth", "testdata", "recipe")
	if err = os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(filepath.Join("tensile-auth", "testdata")) })
	src := "package recipe\n\nimport \"net/http\"\n\n" + string(dedent(m[1])) +
		"\nfunc servePage(http.ResponseWriter, *http.Request) {}\n\nvar _ = newServer\n"
	if err = os.WriteFile(filepath.Join(dir, "recipe.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "go", "vet", "-mod=mod", "./tensile-auth/testdata/recipe")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the skill's recipe doesn't compile:\n%s\n%s", out, src)
	}
}

// dedent removes the three-space indent the recipe has inside a list.
func dedent(b []byte) []byte {
	return regexp.MustCompile(`(?m)^ {3}`).ReplaceAll(b, nil)
}
