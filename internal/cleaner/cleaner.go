package cleaner

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/x0c/disksweep/internal/config"
	"github.com/x0c/disksweep/internal/platform"
	"github.com/x0c/disksweep/internal/safety"
	"github.com/x0c/disksweep/internal/scanner"
	"github.com/x0c/disksweep/internal/types"
)

func BuildPlanFromReport(rep types.ScanReport, includeDeps bool) types.PlanRecord {
	items := make([]types.PlanItem, 0)
	var total int64
	for _, c := range rep.Candidates {
		if c.Status != types.StatusReclaimable {
			continue
		}
		items = append(items, types.PlanItem{
			ID:             c.ID,
			Path:           c.Path,
			TargetKind:     c.TargetKind,
			ProjectRoot:    c.ProjectRoot,
			RuleID:         c.RuleID,
			Ecosystem:      c.Ecosystem,
			AllocatedBytes: c.AllocatedBytes,
			NewestMtime:    c.NewestMtime,
			Fingerprint:    c.Fingerprint,
		})
		total += c.AllocatedBytes
	}
	now := time.Now()
	return types.PlanRecord{
		PlanID:      rep.PlanID,
		CreatedAt:   now.UTC().Format(time.RFC3339),
		CreatedUnix: now.Unix(),
		MinAgeSec:   rep.MinAgeSec,
		IncludeDeps: includeDeps,
		ItemCount:   len(items),
		TotalBytes:  total,
		TotalHuman:  types.HumanBytes(total),
		Items:       items,
	}
}

func SavePlan(paths config.Paths, rec types.PlanRecord) (string, error) {
	if err := os.MkdirAll(paths.PlansDir, 0o700); err != nil {
		return "", err
	}
	target := filepath.Join(paths.PlansDir, rec.PlanID+".json")
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return "", err
	}
	if err := writeAtomic(target, raw, 0o600); err != nil {
		return "", err
	}
	return target, nil
}

func LoadPlan(paths config.Paths, planID string) (types.PlanRecord, error) {
	var rec types.PlanRecord
	cleanID := filepath.Base(strings.TrimSpace(planID))
	if cleanID == "" || cleanID == "." || cleanID == ".." {
		return rec, fmt.Errorf("invalid plan id %q", planID)
	}
	target := filepath.Join(paths.PlansDir, cleanID+".json")
	raw, err := os.ReadFile(target)
	if err != nil {
		return rec, err
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		return rec, err
	}
	return rec, nil
}

type ExecuteOptions struct {
	Paths     config.Paths
	Config    config.UserConfig
	Plan      types.PlanRecord
	Mode      types.CleanMode
	DryRun            bool
	FreshFromLiveScan bool
	OnlyRules map[string]bool
	BinPath   string
}

func Execute(opts ExecuteOptions) (types.CleanReport, error) {
	now := time.Now()
	runID := fmt.Sprintf("run-%s-%s", now.Format("20060102-150405"), shortHex(opts.Plan.PlanID+now.String(), 6))
	bin := opts.BinPath
	if bin == "" {
		bin = "disksweep"
	}

	diskProbePath := "/"
	if len(opts.Plan.Items) > 0 {
		diskProbePath = filepath.Dir(opts.Plan.Items[0].Path)
	} else if home, err := os.UserHomeDir(); err == nil && home != "" {
		diskProbePath = home
	}
	duBefore, _ := platform.GetDiskUsage(diskProbePath)

	busyProcs := platform.SnapshotBusyBuildProcesses()
	pol := safety.NewPolicy(opts.Config, 0, opts.Plan.IncludeDeps, busyProcs)
	gates := safety.DefaultGates()

	var stageRunDir string
	var stagedItems []types.StagedItem
	if !opts.DryRun && opts.Mode == types.ModeStage && len(opts.Plan.Items) > 0 {
		stageRunDir = filepath.Join(opts.Paths.StagingDir, runID)
		if err := os.MkdirAll(filepath.Join(stageRunDir, "items"), 0o700); err != nil {
			return types.CleanReport{}, fmt.Errorf("create staging dir: %w", err)
		}
	}

	var outcomes []types.CleanItemOutcome
	var processed, skipped, failed int
	var estimatedBytes int64

	for idx, item := range opts.Plan.Items {
		if len(opts.OnlyRules) > 0 && !opts.OnlyRules[item.RuleID] {
			continue
		}

		if opts.DryRun && opts.FreshFromLiveScan {
			processed++
			estimatedBytes += item.AllocatedBytes
			outcomes = append(outcomes, types.CleanItemOutcome{
				Path:           item.Path,
				RuleID:         item.RuleID,
				Action:         "dry_run",
				AllocatedBytes: item.AllocatedBytes,
				AllocatedHuman: types.HumanBytes(item.AllocatedBytes),
			})
			continue
		}
		info, err := os.Lstat(item.Path)
		if err != nil {
			if os.IsNotExist(err) {
				skipped++
				outcomes = append(outcomes, types.CleanItemOutcome{
					Path:   item.Path,
					RuleID: item.RuleID,
					Action: "skipped",
					Reason: "already_removed",
				})
				continue
			}
			failed++
			outcomes = append(outcomes, types.CleanItemOutcome{
				Path:   item.Path,
				RuleID: item.RuleID,
				Action: "failed",
				Reason: err.Error(),
			})
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			skipped++
			outcomes = append(outcomes, types.CleanItemOutcome{
				Path:   item.Path,
				RuleID: item.RuleID,
				Action: "skipped",
				Reason: "is_symlink",
			})
			continue
		}

		curBytes, curNewest, hasArchive, mErr := scanner.MeasureSingleTarget(item.Path, item.TargetKind)
		if mErr != nil {
			failed++
			outcomes = append(outcomes, types.CleanItemOutcome{
				Path:   item.Path,
				RuleID: item.RuleID,
				Action: "failed",
				Reason: mErr.Error(),
			})
			continue
		}
		if item.NewestMtime > 0 && curNewest > item.NewestMtime {
			skipped++
			outcomes = append(outcomes, types.CleanItemOutcome{
				Path:           item.Path,
				RuleID:         item.RuleID,
				Action:         "skipped",
				AllocatedBytes: curBytes,
				AllocatedHuman: types.HumanBytes(curBytes),
				Reason:         "modified_since_plan",
			})
			continue
		}

		st, blocks := safety.Evaluate(safety.EvalInput{
			Path:                  item.Path,
			TargetKind:            item.TargetKind,
			ProjectRoot:           item.ProjectRoot,
			Tier:                  types.TierSafe,
			NewestMtime:           curNewest,
			HasDeliverableArchive: hasArchive,
			ArchiveExample:        "detected during preflight",
		}, pol, gates)
		if st == types.StatusBlocked && len(blocks) > 0 {
			skipped++
			outcomes = append(outcomes, types.CleanItemOutcome{
				Path:           item.Path,
				RuleID:         item.RuleID,
				Action:         "skipped",
				AllocatedBytes: curBytes,
				AllocatedHuman: types.HumanBytes(curBytes),
				Reason:         blocks[0].Code + ": " + blocks[0].Message,
			})
			continue
		}

		if opts.DryRun {
			processed++
			estimatedBytes += curBytes
			outcomes = append(outcomes, types.CleanItemOutcome{
				Path:           item.Path,
				RuleID:         item.RuleID,
				Action:         "dry_run",
				AllocatedBytes: curBytes,
				AllocatedHuman: types.HumanBytes(curBytes),
			})
			continue
		}

		switch opts.Mode {
		case types.ModeStage:
			dst := filepath.Join(stageRunDir, "items", fmt.Sprintf("%03d-%s", idx+1, filepath.Base(item.Path)))
			if err := platform.MovePathSafe(item.Path, dst); err != nil {
				failed++
				outcomes = append(outcomes, types.CleanItemOutcome{
					Path:   item.Path,
					RuleID: item.RuleID,
					Action: "failed",
					Reason: err.Error(),
				})
				continue
			}
			processed++
			estimatedBytes += curBytes
			stagedItems = append(stagedItems, types.StagedItem{
				ID:             item.ID,
				OriginalPath:   item.Path,
				StagedPath:     dst,
				TargetKind:     item.TargetKind,
				RuleID:         item.RuleID,
				AllocatedBytes: curBytes,
			})
			outcomes = append(outcomes, types.CleanItemOutcome{
				Path:           item.Path,
				RuleID:         item.RuleID,
				Action:         "staged",
				Destination:    dst,
				AllocatedBytes: curBytes,
				AllocatedHuman: types.HumanBytes(curBytes),
			})

		case types.ModeTrash:
			dst, err := platform.MoveToTrash(item.Path)
			if err != nil {
				failed++
				outcomes = append(outcomes, types.CleanItemOutcome{
					Path:   item.Path,
					RuleID: item.RuleID,
					Action: "failed",
					Reason: err.Error(),
				})
				continue
			}
			processed++
			estimatedBytes += curBytes
			outcomes = append(outcomes, types.CleanItemOutcome{
				Path:           item.Path,
				RuleID:         item.RuleID,
				Action:         "trashed",
				Destination:    dst,
				AllocatedBytes: curBytes,
				AllocatedHuman: types.HumanBytes(curBytes),
			})

		case types.ModePermanent:
			if err := os.RemoveAll(item.Path); err != nil {
				failed++
				outcomes = append(outcomes, types.CleanItemOutcome{
					Path:   item.Path,
					RuleID: item.RuleID,
					Action: "failed",
					Reason: err.Error(),
				})
				continue
			}
			processed++
			estimatedBytes += curBytes
			outcomes = append(outcomes, types.CleanItemOutcome{
				Path:           item.Path,
				RuleID:         item.RuleID,
				Action:         "deleted",
				AllocatedBytes: curBytes,
				AllocatedHuman: types.HumanBytes(curBytes),
			})
		}
	}

	restoreCmd := ""
	if !opts.DryRun && opts.Mode == types.ModeStage {
		if len(stagedItems) > 0 {
			manifest := types.StagingManifest{
				RunID:       runID,
				PlanID:      opts.Plan.PlanID,
				CreatedAt:   now.UTC().Format(time.RFC3339),
				CreatedUnix: now.Unix(),
				StagingDir:  stageRunDir,
				TotalBytes:  estimatedBytes,
				TotalHuman:  types.HumanBytes(estimatedBytes),
				Restored:    false,
				Items:       stagedItems,
			}
			raw, _ := json.MarshalIndent(manifest, "", "  ")
			_ = writeAtomic(filepath.Join(stageRunDir, "manifest.json"), raw, 0o600)
			restoreCmd = bin + " restore " + runID
		} else if stageRunDir != "" {
			_ = os.RemoveAll(stageRunDir)
			stageRunDir = ""
		}
	}

	duAfter, _ := platform.GetDiskUsage(diskProbePath)
	var delta int64
	if duAfter.FreeBytes >= duBefore.FreeBytes {
		delta = int64(duAfter.FreeBytes - duBefore.FreeBytes)
	} else {
		delta = -int64(duBefore.FreeBytes - duAfter.FreeBytes)
	}

	if !opts.DryRun && processed > 0 {
		_ = appendAudit(opts.Paths, runID, opts.Plan.PlanID, "clean", string(opts.Mode), processed, estimatedBytes, duBefore.FreeBytes, duAfter.FreeBytes)
	}

	statusStr := "applied"
	switch {
	case opts.DryRun:
		statusStr = "dry_run"
	case failed > 0 && processed > 0:
		statusStr = "partial"
	case processed == 0 && failed == 0:
		statusStr = "unchanged"
	}

	return types.CleanReport{
		Status:         statusStr,
		RunID:          runID,
		PlanID:         opts.Plan.PlanID,
		Mode:           opts.Mode,
		DryRun:         opts.DryRun,
		StagingDir:     stageRunDir,
		ProcessedCount: processed,
		SkippedCount:   skipped,
		FailedCount:    failed,
		EstimatedBytes: estimatedBytes,
		EstimatedHuman: types.HumanBytes(estimatedBytes),
		DiskFreeBefore: duBefore.FreeBytes,
		DiskFreeAfter:  duAfter.FreeBytes,
		DiskDeltaBytes: delta,
		DiskDeltaHuman: types.HumanBytes(delta),
		RestoreCommand: restoreCmd,
		Outcomes:       outcomes,
	}, nil
}

type RestoreResult struct {
	Status        string   `json:"status"` // restored | unchanged | partial
	RunID         string   `json:"run_id"`
	RestoredCount int      `json:"restored_count"`
	RestoredBytes int64    `json:"restored_bytes"`
	RestoredHuman string   `json:"restored_human"`
	SkippedPaths  []string `json:"skipped_paths,omitempty"`
}

func RestoreStagingRun(paths config.Paths, runID string) (RestoreResult, error) {
	cleanRun := filepath.Base(strings.TrimSpace(runID))
	runDir := filepath.Join(paths.StagingDir, cleanRun)
	manifestPath := filepath.Join(runDir, "manifest.json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("staging run %q not found: %w", cleanRun, err)
	}
	var mf types.StagingManifest
	if err := json.Unmarshal(raw, &mf); err != nil {
		return RestoreResult{}, err
	}
	// Idempotent convergence when called again on an already-restored run
	if mf.Restored {
		return RestoreResult{
			Status:        "unchanged",
			RunID:         cleanRun,
			RestoredCount: 0,
			RestoredBytes: 0,
			RestoredHuman: "0 B",
		}, nil
	}

	var res RestoreResult
	res.RunID = cleanRun
	for _, it := range mf.Items {
		if _, err := os.Lstat(it.OriginalPath); err == nil {
			res.SkippedPaths = append(res.SkippedPaths, it.OriginalPath+" (destination already exists)")
			continue
		}
		if err := platform.MovePathSafe(it.StagedPath, it.OriginalPath); err != nil {
			return res, fmt.Errorf("restore %s -> %s: %w", it.StagedPath, it.OriginalPath, err)
		}
		res.RestoredCount++
		res.RestoredBytes += it.AllocatedBytes
	}
	res.RestoredHuman = types.HumanBytes(res.RestoredBytes)

	if len(res.SkippedPaths) == 0 {
		res.Status = "restored"
		mf.Restored = true
		updated, _ := json.MarshalIndent(mf, "", "  ")
		_ = writeAtomic(manifestPath, updated, 0o600)
	} else {
		res.Status = "partial"
	}
	du, _ := platform.GetDiskUsage(paths.BaseDir)
	if res.RestoredCount > 0 {
		_ = appendAudit(paths, cleanRun, mf.PlanID, "restore", "stage", res.RestoredCount, res.RestoredBytes, du.FreeBytes, du.FreeBytes)
	}
	return res, nil
}

func ListStagingRuns(paths config.Paths) ([]types.StagingManifest, error) {
	entries, err := os.ReadDir(paths.StagingDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []types.StagingManifest{}, nil
		}
		return nil, err
	}
	out := make([]types.StagingManifest, 0)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(paths.StagingDir, e.Name(), "manifest.json"))
		if err != nil {
			continue
		}
		var mf types.StagingManifest
		if json.Unmarshal(raw, &mf) == nil {
			out = append(out, mf)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedUnix > out[j].CreatedUnix })
	return out, nil
}

type PurgeResult struct {
	Status         string   `json:"status"`
	PurgedRuns     []string `json:"purged_runs"`
	ReclaimedBytes int64    `json:"reclaimed_bytes"`
	ReclaimedHuman string   `json:"reclaimed_human"`
	DiskDeltaBytes int64    `json:"disk_delta_bytes"`
	DiskDeltaHuman string   `json:"disk_delta_human"`
}

func PurgeStaging(paths config.Paths, runID string, purgeAll bool) (PurgeResult, error) {
	runs, err := ListStagingRuns(paths)
	if err != nil {
		return PurgeResult{}, err
	}
	duBefore, _ := platform.GetDiskUsage(paths.BaseDir)
	res := PurgeResult{PurgedRuns: []string{}}
	for _, mf := range runs {
		if !purgeAll && mf.RunID != runID {
			continue
		}
		if err := os.RemoveAll(mf.StagingDir); err != nil {
			return res, err
		}
		res.PurgedRuns = append(res.PurgedRuns, mf.RunID)
		if !mf.Restored {
			res.ReclaimedBytes += mf.TotalBytes
		}
	}
	if !purgeAll && len(res.PurgedRuns) == 0 {
		return res, fmt.Errorf("staging run %q not found", runID)
	}
	duAfter, _ := platform.GetDiskUsage(paths.BaseDir)
	var delta int64
	if duAfter.FreeBytes >= duBefore.FreeBytes {
		delta = int64(duAfter.FreeBytes - duBefore.FreeBytes)
	}
	res.Status = "purged"
	if len(res.PurgedRuns) == 0 {
		res.Status = "unchanged"
	}
	res.ReclaimedHuman = types.HumanBytes(res.ReclaimedBytes)
	res.DiskDeltaBytes = delta
	res.DiskDeltaHuman = types.HumanBytes(delta)
	if len(res.PurgedRuns) > 0 {
		_ = appendAudit(paths, strings.Join(res.PurgedRuns, ","), "", "purge_staging", "permanent", len(res.PurgedRuns), res.ReclaimedBytes, duBefore.FreeBytes, duAfter.FreeBytes)
	}
	return res, nil
}

func ReadAuditEntries(paths config.Paths, limit int) ([]types.AuditEntry, error) {
	f, err := os.Open(paths.AuditFile)
	if err != nil {
		if os.IsNotExist(err) {
			return []types.AuditEntry{}, nil
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()

	all := make([]types.AuditEntry, 0)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e types.AuditEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, err
		}
		all = append(all, e)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if limit > 0 && len(all) > limit {
		all = all[len(all)-limit:]
	}
	return all, nil
}

func VerifyAuditChain(paths config.Paths) (int, error) {
	entries, err := ReadAuditEntries(paths, 0)
	if err != nil {
		return 0, err
	}
	prev := "genesis"
	for i, e := range entries {
		if e.Seq != i+1 {
			return i, fmt.Errorf("audit sequence gap at entry %d (got seq=%d)", i+1, e.Seq)
		}
		if e.PrevHash != prev {
			return i, fmt.Errorf("audit prev_hash mismatch at seq=%d", e.Seq)
		}
		expected := computeAuditHash(e)
		if e.Hash != expected {
			return i, fmt.Errorf("audit hash tampered at seq=%d", e.Seq)
		}
		prev = e.Hash
	}
	return len(entries), nil
}

func appendAudit(paths config.Paths, runID, planID, action, mode string, count int, bytesAffected int64, freeBefore, freeAfter uint64) error {
	if err := os.MkdirAll(filepath.Dir(paths.AuditFile), 0o700); err != nil {
		return err
	}
	existing, _ := ReadAuditEntries(paths, 0)
	seq := len(existing) + 1
	prev := "genesis"
	if len(existing) > 0 {
		prev = existing[len(existing)-1].Hash
	}
	entry := types.AuditEntry{
		Seq:            seq,
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		RunID:          runID,
		PlanID:         planID,
		Action:         action,
		Mode:           mode,
		ItemCount:      count,
		BytesAffected:  bytesAffected,
		DiskFreeBefore: freeBefore,
		DiskFreeAfter:  freeAfter,
		PrevHash:       prev,
	}
	entry.Hash = computeAuditHash(entry)
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(paths.AuditFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, wErr := f.Write(append(line, '\n'))
	cErr := f.Close()
	if wErr != nil {
		return wErr
	}
	return cErr
}

func computeAuditHash(e types.AuditEntry) string {
	payload := fmt.Sprintf("%d|%s|%s|%s|%s|%s|%d|%d|%d|%d|%s",
		e.Seq, e.Timestamp, e.RunID, e.PlanID, e.Action, e.Mode,
		e.ItemCount, e.BytesAffected, e.DiskFreeBefore, e.DiskFreeAfter, e.PrevHash)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

func shortHex(s string, n int) string {
	sum := sha256.Sum256([]byte(s))
	h := hex.EncodeToString(sum[:])
	if n < len(h) {
		return h[:n]
	}
	return h
}

func writeAtomic(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".disksweep-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	_ = tmp.Chmod(perm)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanup = false
	return nil
}
