package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"disksweep/internal/cleaner"
	"disksweep/internal/cli"
	"disksweep/internal/config"
	"disksweep/internal/rules"
	"disksweep/internal/scanner"
	"disksweep/internal/types"
)

func TestScannerSafetyGatesAndStageRestoreAuditLifecycle(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("DISKSWEEP_CONFIG_DIR", cfgDir)

	ws := t.TempDir()
	oldTime := time.Now().Add(-10 * 24 * time.Hour)
	recentTime := time.Now().Add(-10 * time.Minute)

	// 1. Old reclaimable Rust target (10 days old, even if parent directory mtime is bumped now!)
	oldRust := filepath.Join(ws, "crate-old")
	mustWriteAged(t, filepath.Join(oldRust, "Cargo.toml"), "[package]\nname = \"old\"\n", oldTime)
	oldArtifact := filepath.Join(oldRust, "target", "release", "libold.rlib")
	mustWriteAged(t, oldArtifact, string(bytes.Repeat([]byte("A"), 64*1024)), oldTime)
	_ = os.Chtimes(filepath.Join(oldRust, "target"), time.Now(), time.Now())

	// 2. Active recent SwiftPM .build (10 minutes old -> must stay active_recent under 72h min-age)
	recentSwift := filepath.Join(ws, "swift-active")
	mustWriteAged(t, filepath.Join(recentSwift, "Package.swift"), "// swift-tools-version:6.0\n", recentTime)
	mustWriteAged(t, filepath.Join(recentSwift, ".build", "debug", "mod.swiftmodule"), "data", recentTime)

	// 3. Xcode build containing a packaged .dmg archive -> must be BLOCKED by DeliverableArchiveGate
	archivedXcode := filepath.Join(ws, "mac-archived")
	mustWriteAged(t, filepath.Join(archivedXcode, "project.yml"), "name: Demo\n", oldTime)
	mustWriteAged(t, filepath.Join(archivedXcode, "build", "App-1.0.dmg"), "dmg-binary", oldTime)

	// 4. Symlinked target pointing to external folder -> must NEVER be traversed or deleted
	extTarget := filepath.Join(t.TempDir(), "external-cold-cache")
	mustWriteAged(t, filepath.Join(extTarget, "precious.bin"), "keep-me", oldTime)
	symProj := filepath.Join(ws, "crate-symlink")
	mustWriteAged(t, filepath.Join(symProj, "Cargo.toml"), "[package]\nname = \"sym\"\n", oldTime)
	if err := os.Symlink(extTarget, filepath.Join(symProj, "target")); err != nil {
		t.Skipf("symlink unsupported in test env: %v", err)
	}

	// 5. Node node_modules -> opt_in_deps by default
	nodeProj := filepath.Join(ws, "web-app")
	mustWriteAged(t, filepath.Join(nodeProj, "package.json"), "{}\n", oldTime)
	mustWriteAged(t, filepath.Join(nodeProj, "node_modules", "pkg", "index.js"), "export {}", oldTime)

	eng, err := rules.LoadEngine("", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := scanner.Run(scanner.Options{
		Roots:        []types.RootInfo{{Path: ws, Kind: "workspace", Source: "flag"}},
		Engine:       eng,
		MinAge:       72 * time.Hour,
		MinSizeBytes: 0,
		IncludeDeps:  false,
	})
	if err != nil {
		t.Fatalf("scanner.Run: %v", err)
	}

	byPath := make(map[string]types.Candidate)
	for _, c := range rep.Candidates {
		byPath[c.Path] = c
	}

	if _, foundSym := byPath[filepath.Join(symProj, "target")]; foundSym {
		t.Fatalf("symlinked target must never be enrolled as candidate")
	}
	if c, ok := byPath[filepath.Join(oldRust, "target")]; !ok || c.Status != types.StatusReclaimable {
		t.Fatalf("expected crate-old/target reclaimable, got %+v", c)
	}
	if c, ok := byPath[filepath.Join(recentSwift, ".build")]; !ok || c.Status != types.StatusActive {
		t.Fatalf("expected swift-active/.build active_recent, got %+v", c)
	}
	if c, ok := byPath[filepath.Join(archivedXcode, "build")]; !ok || c.Status != types.StatusBlocked {
		t.Fatalf("expected mac-archived/build blocked due to .dmg archive, got %+v", c)
	}
	if c, ok := byPath[filepath.Join(nodeProj, "node_modules")]; !ok || c.Status != types.StatusOptInDeps {
		t.Fatalf("expected node_modules opt_in_deps by default, got %+v", c)
	}

	// Optimistic lock protection when a directory is modified AFTER plan creation
	paths, err := config.ResolvePaths()
	if err != nil {
		t.Fatal(err)
	}
	planRec := cleaner.BuildPlanFromReport(rep, false)
	if planRec.ItemCount != 1 {
		t.Fatalf("expected 1 reclaimable item in plan, got %d", planRec.ItemCount)
	}
	if _, err := cleaner.SavePlan(paths, planRec); err != nil {
		t.Fatal(err)
	}

	concurrentFile := filepath.Join(oldRust, "target", "fresh.o")
	mustWriteAged(t, concurrentFile, "live-compile", time.Now().Add(2*time.Second))
	cleanSkipRep, err := cleaner.Execute(cleaner.ExecuteOptions{
		Paths: paths,
		Plan:  planRec,
		Mode:  types.ModeStage,
	})
	if err != nil {
		t.Fatal(err)
	}
	if cleanSkipRep.SkippedCount != 1 || cleanSkipRep.ProcessedCount != 0 {
		t.Fatalf("expected optimistic lock to skip modified directory, got %+v", cleanSkipRep)
	}
	_ = os.Remove(concurrentFile)

	// Full Stage -> Restore -> Audit Verify cycle
	mustWriteAged(t, oldArtifact, string(bytes.Repeat([]byte("A"), 64*1024)), oldTime)
	if code := cli.Run([]string{"plan", "--roots", ws, "--min-size", "0", "--json"}, "1.0.0", "abc1234"); code != types.ExitSuccess {
		t.Fatalf("cli plan failed with exit %d", code)
	}

	rep2, _ := scanner.Run(scanner.Options{
		Roots:  []types.RootInfo{{Path: ws, Kind: "workspace", Source: "flag"}},
		Engine: eng,
		MinAge: 72 * time.Hour,
	})
	plan2 := cleaner.BuildPlanFromReport(rep2, false)
	_, _ = cleaner.SavePlan(paths, plan2)

	stageRep, err := cleaner.Execute(cleaner.ExecuteOptions{
		Paths: paths,
		Plan:  plan2,
		Mode:  types.ModeStage,
	})
	if err != nil || stageRep.ProcessedCount != 1 {
		t.Fatalf("stage clean failed: err=%v rep=%+v", err, stageRep)
	}
	if _, err := os.Lstat(filepath.Join(oldRust, "target")); !os.IsNotExist(err) {
		t.Fatalf("expected target to be moved out during stage")
	}

	restoreRes, err := cleaner.RestoreStagingRun(paths, stageRep.RunID)
	if err != nil || restoreRes.RestoredCount != 1 {
		t.Fatalf("restore failed: err=%v res=%+v", err, restoreRes)
	}
	restoredBytes, err := os.ReadFile(oldArtifact)
	if err != nil || len(restoredBytes) != 64*1024 {
		t.Fatalf("restored artifact missing or corrupted: err=%v len=%d", err, len(restoredBytes))
	}

	verifiedCount, err := cleaner.VerifyAuditChain(paths)
	if err != nil || verifiedCount != 2 {
		t.Fatalf("VerifyAuditChain: count=%d err=%v", verifiedCount, err)
	}

	if _, err := os.Lstat(filepath.Join(extTarget, "precious.bin")); err != nil {
		t.Fatalf("external symlink target was harmed: %v", err)
	}

	code := cli.Run([]string{"clean", "--roots", ws, "--mode", "permanent", "--no-input", "--json"}, "1.0.0", "abc1234")
	if code != types.ExitUsage {
		t.Fatalf("expected plan_required exit code %d, got %d", types.ExitUsage, code)
	}

	var env types.Envelope
	rawSchema, _ := json.Marshal(types.Envelope{OK: true})
	_ = json.Unmarshal(rawSchema, &env)
}

func mustWriteAged(t *testing.T, p, content string, mtime time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}
