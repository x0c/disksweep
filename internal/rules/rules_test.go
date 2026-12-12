package rules_test

import (
	"os"
	"path/filepath"
	"testing"

	"disksweep/internal/rules"
	"disksweep/internal/types"
)

func TestContextAwareClassificationAndSourceProtection(t *testing.T) {
	tmp := t.TempDir()
	eng, err := rules.LoadEngine("", nil, nil)
	if err != nil {
		t.Fatalf("LoadEngine: %v", err)
	}

	// 1. Valid Rust Cargo target
	rustProj := filepath.Join(tmp, "my-rust-crate")
	mustMkdir(t, filepath.Join(rustProj, "target", "debug"))
	mustWrite(t, filepath.Join(rustProj, "Cargo.toml"), "[package]\nname = \"demo\"\n")
	res, _ := eng.Explain(filepath.Join(rustProj, "target"), "workspace")
	if !res.Matched || res.Rule.ID != "rust-cargo-target" {
		t.Fatalf("expected rust-cargo-target, got matched=%v id=%s", res.Matched, res.Rule.ID)
	}

	// 2. Unrelated folder named "target" with no Cargo.toml/pom.xml/build.sbt must NOT match
	plainProj := filepath.Join(tmp, "business-docs")
	mustMkdir(t, filepath.Join(plainProj, "target"))
	mustWrite(t, filepath.Join(plainProj, "target", "q4-goals.md"), "# Q4")
	res2, _ := eng.Explain(filepath.Join(plainProj, "target"), "workspace")
	if res2.Matched {
		t.Fatalf("expected unrelated target/ NOT to match, but matched %s", res2.Rule.ID)
	}

	// 3. Go source package named "build/" containing .go source files must NOT match
	goProj := filepath.Join(tmp, "my-go-tool")
	mustMkdir(t, filepath.Join(goProj, "build"))
	mustWrite(t, filepath.Join(goProj, "go.mod"), "module example.com/m\n")
	mustWrite(t, filepath.Join(goProj, "build", "builder.go"), "package build\n")
	res3, _ := eng.Explain(filepath.Join(goProj, "build"), "workspace")
	if res3.Matched {
		t.Fatalf("expected Go source package build/ to be protected by forbid_source_exts, matched %s", res3.Rule.ID)
	}

	// 4. Prefixed Xcode .derivedData-mac-release variant matches automatically
	iosProj := filepath.Join(tmp, "ios-app")
	mustMkdir(t, filepath.Join(iosProj, ".derivedData-mac-release", "Build"))
	res4, _ := eng.Explain(filepath.Join(iosProj, ".derivedData-mac-release"), "workspace")
	if !res4.Matched || res4.Rule.ID != "xcode-local-derived-data" {
		t.Fatalf("expected xcode-local-derived-data, got matched=%v id=%s", res4.Matched, res4.Rule.ID)
	}

	// 5. Official CACHEDIR.TAG matches generic rule; fake header does not
	validCache := filepath.Join(tmp, "my-tool-cache")
	mustMkdir(t, validCache)
	mustWrite(t, filepath.Join(validCache, "CACHEDIR.TAG"), "Signature: 8a477f597d28d172789f06886806bc55\n# Created by tool\n")
	res5, _ := eng.Explain(validCache, "workspace")
	if !res5.Matched || res5.Rule.ID != "cachedir-tag-standard" {
		t.Fatalf("expected cachedir-tag-standard, got matched=%v id=%s", res5.Matched, res5.Rule.ID)
	}

	fakeCache := filepath.Join(tmp, "fake-cache")
	mustMkdir(t, fakeCache)
	mustWrite(t, filepath.Join(fakeCache, "CACHEDIR.TAG"), "not a valid signature")
	res6, _ := eng.Explain(fakeCache, "workspace")
	if res6.Matched {
		t.Fatalf("expected invalid CACHEDIR.TAG to be rejected, matched %s", res6.Rule.ID)
	}
}

func TestCustomJSONCRuleOverrideAndExtension(t *testing.T) {
	rulesDir := t.TempDir()
	customJSONC := `{
  // Add Unity cache rule in JSONC format
  "version": 1,
  "rules": [
    {
      "id": "unity-library",
      "name": "Unity Library Cache",
      "ecosystem": "unity",
      "tier": "safe",
      "priority": 95,
      "dir_names": ["Library"],
      "parent_markers": ["ProjectSettings"]
    }
  ]
}`
	mustWrite(t, filepath.Join(rulesDir, "unity.jsonc"), customJSONC)

	eng, err := rules.LoadEngine(rulesDir, nil, []string{"python-tool-cache"})
	if err != nil {
		t.Fatalf("LoadEngine with custom rules: %v", err)
	}

	unityGame := filepath.Join(t.TempDir(), "space-game")
	mustMkdir(t, filepath.Join(unityGame, "ProjectSettings"))
	mustMkdir(t, filepath.Join(unityGame, "Library"))

	res, _ := eng.Explain(filepath.Join(unityGame, "Library"), "workspace")
	if !res.Matched || res.Rule.ID != "unity-library" || res.Rule.Tier != types.TierSafe {
		t.Fatalf("expected custom unity-library rule to match, got %+v", res)
	}

	for _, r := range eng.Rules() {
		if r.ID == "python-tool-cache" {
			t.Fatalf("expected python-tool-cache to be disabled")
		}
	}
}

func mustMkdir(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(p, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustWrite(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
