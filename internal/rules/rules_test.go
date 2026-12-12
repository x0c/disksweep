package rules_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/x0c/disksweep/internal/rules"
	"github.com/x0c/disksweep/internal/types"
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

	// 4. Custom-named Xcode DerivedData (.doc-init-dd) with WorkspacePath in info.plist matches;
	//    App source folder with normal Info.plist (CFBundleIdentifier, no WorkspacePath) does NOT match!
	customDD := filepath.Join(tmp, ".doc-init-dd")
	mustMkdir(t, filepath.Join(customDD, "Build"))
	mustWrite(t, filepath.Join(customDD, "info.plist"), "<plist><dict><key>WorkspacePath</key><string>/tmp/App.xcodeproj</string></dict></plist>")
	resDD, _ := eng.Explain(customDD, "workspace")
	if !resDD.Matched || resDD.Rule.ID != "xcode-derived-data-signature" {
		t.Fatalf("expected custom-named Xcode DerivedData to match xcode-derived-data-signature, got %+v", resDD)
	}

	appSrc := filepath.Join(tmp, "AppSource")
	mustMkdir(t, filepath.Join(appSrc, "Build"))
	mustWrite(t, filepath.Join(appSrc, "info.plist"), "<plist><dict><key>CFBundleIdentifier</key><string>com.example.App</string></dict></plist>")
	resAppSrc, _ := eng.Explain(appSrc, "workspace")
	if resAppSrc.Matched {
		t.Fatalf("expected app Info.plist without WorkspacePath NOT to match, got %s", resAppSrc.Rule.ID)
	}

	// 5. Compiled Go *.test binary with Mach-O magic matches; plain text *.test fixture does NOT match!
	machoBin := append([]byte{0xCF, 0xFA, 0xED, 0xFE}, bytes.Repeat([]byte{0x00}, 1100000)...)
	binTestPath := filepath.Join(goProj, "daemon.test")
	if err := os.WriteFile(binTestPath, machoBin, 0o755); err != nil {
		t.Fatal(err)
	}
	resBin, _ := eng.Explain(binTestPath, "workspace")
	if !resBin.Matched || resBin.Rule.ID != "go-compiled-test-binary" {
		t.Fatalf("expected compiled daemon.test to match go-compiled-test-binary, got %+v", resBin)
	}

	txtTestPath := filepath.Join(goProj, "golden.test")
	mustWrite(t, txtTestPath, string(bytes.Repeat([]byte("golden text "), 100000)))
	resTxt, _ := eng.Explain(txtTestPath, "workspace")
	if resTxt.Matched {
		t.Fatalf("expected plain text golden.test NOT to match, got %s", resTxt.Rule.ID)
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
