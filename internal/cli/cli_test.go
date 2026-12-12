package cli_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/x0c/disksweep/internal/cleaner"
	"github.com/x0c/disksweep/internal/cli"
	"github.com/x0c/disksweep/internal/config"
	"github.com/x0c/disksweep/internal/rules"
	"github.com/x0c/disksweep/internal/scanner"
	"github.com/x0c/disksweep/internal/types"
)

func TestAgentFriendlyCLIContractsAndSafetyGates(t *testing.T) {
	cfgDir := t.TempDir()
	t.Setenv("DISKSWEEP_CONFIG_DIR", cfgDir)

	ws := t.TempDir()
	oldTime := time.Now().Add(-10 * 24 * time.Hour)
	recentTime := time.Now().Add(-10 * time.Minute)

	// 1. Old reclaimable Rust target
	oldRust := filepath.Join(ws, "crate-old")
	mustWriteAged(t, filepath.Join(oldRust, "Cargo.toml"), "[package]\nname = \"old\"\n", oldTime)
	oldArtifact := filepath.Join(oldRust, "target", "release", "libold.rlib")
	mustWriteAged(t, oldArtifact, string(bytes.Repeat([]byte("A"), 64*1024)), oldTime)
	_ = os.Chtimes(filepath.Join(oldRust, "target"), time.Now(), time.Now())

	// 2. Active recent SwiftPM .build
	recentSwift := filepath.Join(ws, "swift-active")
	mustWriteAged(t, filepath.Join(recentSwift, "Package.swift"), "// swift-tools-version:6.0\n", recentTime)
	mustWriteAged(t, filepath.Join(recentSwift, ".build", "debug", "mod.swiftmodule"), "data", recentTime)

	// 3. Xcode build containing a packaged .dmg archive -> BLOCKED by DeliverableArchiveGate
	archivedXcode := filepath.Join(ws, "mac-archived")
	mustWriteAged(t, filepath.Join(archivedXcode, "project.yml"), "name: Demo\n", oldTime)
	mustWriteAged(t, filepath.Join(archivedXcode, "build", "App-1.0.dmg"), "dmg-binary", oldTime)

	// 4. Git-tracked dist/ directory -> BLOCKED by GitTrackedGate!
	trackedGo := filepath.Join(ws, "go-tracked-dist")
	mustWriteAged(t, filepath.Join(trackedGo, "go.mod"), "module example.com/tracked\n", oldTime)
	mustWriteAged(t, filepath.Join(trackedGo, "dist", "manifest.json"), "{}\n", oldTime)
	if _, err := exec.LookPath("git"); err == nil {
		_ = exec.Command("git", "-C", trackedGo, "init").Run()
		_ = exec.Command("git", "-C", trackedGo, "add", "dist/manifest.json").Run()
	}

	// 5. Symlinked target pointing to external folder -> NEVER traversed or deleted
	extTarget := filepath.Join(t.TempDir(), "external-cold-cache")
	mustWriteAged(t, filepath.Join(extTarget, "precious.bin"), "keep-me", oldTime)
	symProj := filepath.Join(ws, "crate-symlink")
	mustWriteAged(t, filepath.Join(symProj, "Cargo.toml"), "[package]\nname = \"sym\"\n", oldTime)
	_ = os.Symlink(extTarget, filepath.Join(symProj, "target"))

	eng, err := rules.LoadEngine("", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := scanner.Run(scanner.Options{
		Roots:        []types.RootInfo{{Path: ws, Kind: "workspace", Source: "flag"}},
		Engine:       eng,
		MinAge:       72 * time.Hour,
		MinSizeBytes: 0,
	})
	if err != nil {
		t.Fatalf("scanner.Run: %v", err)
	}

	byPath := make(map[string]types.Candidate)
	for _, c := range rep.Candidates {
		byPath[c.Path] = c
	}

	if _, foundSym := byPath[filepath.Join(symProj, "target")]; foundSym {
		t.Fatalf("symlinked target must never be enrolled")
	}
	if c, ok := byPath[filepath.Join(trackedGo, "dist")]; ok && c.Status != types.StatusBlocked {
		t.Fatalf("expected Git-tracked dist/ to be blocked by tracked_in_git, got %+v", c)
	}

	// Test agent-friendly CLI error contracts:
	// a) Unknown subcommand -> ExitUsage (2), never 0
	if code := cli.Run([]string{"scna", "--json"}, "0.2.0", "test"); code != types.ExitUsage {
		t.Fatalf("expected ExitUsage (2) on misspelled command, got %d", code)
	}
	// b) Surplus positional arg on doctor -> ExitUsage (2)
	if code := cli.Run([]string{"doctor", "unexpected", "--json"}, "0.2.0", "test"); code != types.ExitUsage {
		t.Fatalf("expected ExitUsage (2) on surplus positional, got %d", code)
	}
	// c) describe offline contract -> ExitSuccess (0), unknown describe target -> ExitNotFound (3)
	if code := cli.Run([]string{"describe", "clean", "--json"}, "0.2.0", "test"); code != types.ExitSuccess {
		t.Fatalf("expected describe clean exit 0, got %d", code)
	}
	if code := cli.Run([]string{"describe", "nonexistent", "--json"}, "0.2.0", "test"); code != types.ExitNotFound {
		t.Fatalf("expected describe nonexistent exit 3, got %d", code)
	}
	// d) --out refuses overwrite without --force -> ExitConflict (5)
	outPath := filepath.Join(t.TempDir(), "report.json")
	_ = os.WriteFile(outPath, []byte("existing"), 0o600)
	if code := cli.Run([]string{"scan", "--roots", ws, "--out", outPath, "--json"}, "0.2.0", "test"); code != types.ExitConflict {
		t.Fatalf("expected ExitConflict (5) when --out exists without --force, got %d", code)
	}
	if code := cli.Run([]string{"scan", "--roots", ws, "--out", outPath, "--force", "--json"}, "0.2.0", "test"); code != types.ExitSuccess {
		t.Fatalf("expected ExitSuccess (0) when --out passed with --force, got %d", code)
	}

	// Test Stage -> Idempotent 2nd Clean -> Restore -> Idempotent 2nd Restore -> Audit Verify
	paths, _ := config.ResolvePaths()
	plan := cleaner.BuildPlanFromReport(rep, false)
	_, _ = cleaner.SavePlan(paths, plan)

	stageRep, err := cleaner.Execute(cleaner.ExecuteOptions{Paths: paths, Plan: plan, Mode: types.ModeStage})
	if err != nil || stageRep.Status != "applied" || stageRep.ProcessedCount != 1 {
		t.Fatalf("first stage expected applied/1, got err=%v rep=%+v", err, stageRep)
	}
	// Second execution of same plan must converge to status="unchanged"
	stageRep2, err := cleaner.Execute(cleaner.ExecuteOptions{Paths: paths, Plan: plan, Mode: types.ModeStage})
	if err != nil || stageRep2.Status != "unchanged" || stageRep2.ProcessedCount != 0 {
		t.Fatalf("second stage expected unchanged/0, got err=%v rep=%+v", err, stageRep2)
	}

	// Restore once -> status="restored", restore twice -> status="unchanged"
	res1, err := cleaner.RestoreStagingRun(paths, stageRep.RunID)
	if err != nil || res1.Status != "restored" {
		t.Fatalf("first restore expected restored, got err=%v res=%+v", err, res1)
	}
	res2, err := cleaner.RestoreStagingRun(paths, stageRep.RunID)
	if err != nil || res2.Status != "unchanged" {
		t.Fatalf("second restore expected idempotent unchanged, got err=%v res=%+v", err, res2)
	}

	if cnt, err := cleaner.VerifyAuditChain(paths); err != nil || cnt != 2 {
		t.Fatalf("audit verify failed: cnt=%d err=%v", cnt, err)
	}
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
