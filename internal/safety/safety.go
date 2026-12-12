package safety

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/x0c/disksweep/internal/config"
	"github.com/x0c/disksweep/internal/platform"
	"github.com/x0c/disksweep/internal/types"
)

type EvalInput struct {
	Path                  string
	TargetKind            string // "" / "dir" | "file"
	RootKind              string
	ProjectRoot           string
	Tier                  types.Tier
	NewestMtime           int64
	HasDeliverableArchive bool
	ArchiveExample        string
	NestedGitDirs         []string
}

type Policy struct {
	Home            string
	ProtectedPaths  []string
	UserExcludes    []string
	BusyProcesses   []platform.BusyProcess
	MinAgeSeconds   int64
	IncludeDeps     bool
	NowUnix         int64
	CurrentUID      uint32
	EnforceUIDMatch bool
	gitIndexCache   *sync.Map
}

type Gate interface {
	Name() string
	Check(in EvalInput, pol Policy) *types.BlockReason
}

func NewPolicy(cfg config.UserConfig, minAge time.Duration, includeDeps bool, busy []platform.BusyProcess) Policy {
	home, _ := os.UserHomeDir()
	var excludes []string
	for _, raw := range cfg.ExcludePaths {
		exp := config.ExpandHome(raw)
		if abs, err := filepath.Abs(exp); err == nil {
			excludes = append(excludes, filepath.Clean(abs))
		}
	}
	uid, hasUID := platform.CurrentUID()
	return Policy{
		Home:            filepath.Clean(home),
		ProtectedPaths:  platform.ProtectedSystemPrefixes(home),
		UserExcludes:    excludes,
		BusyProcesses:   busy,
		MinAgeSeconds:   int64(minAge.Seconds()),
		IncludeDeps:     includeDeps,
		NowUnix:         time.Now().Unix(),
		CurrentUID:      uid,
		EnforceUIDMatch: hasUID,
		gitIndexCache:   &sync.Map{},
	}
}

func DefaultGates() []Gate {
	return []Gate{
		protectedPathGate{},
		symlinkAndOwnerGate{},
		activeProcessGate{},
		deliverableArchiveGate{},
		gitTrackedGate{},
		nestedVCSGate{},
	}
}

func Evaluate(in EvalInput, pol Policy, gates []Gate) (types.CandidateStatus, []types.BlockReason) {
	var blocks []types.BlockReason
	for _, g := range gates {
		if br := g.Check(in, pol); br != nil {
			blocks = append(blocks, *br)
		}
	}
	if len(blocks) > 0 {
		return types.StatusBlocked, blocks
	}
	if in.Tier == types.TierReinstallable && !pol.IncludeDeps {
		return types.StatusOptInDeps, nil
	}
	ageSec := pol.NowUnix - in.NewestMtime
	if in.NewestMtime <= 0 {
		ageSec = pol.MinAgeSeconds + 1
	}
	if pol.MinAgeSeconds > 0 && ageSec < pol.MinAgeSeconds {
		return types.StatusActive, nil
	}
	return types.StatusReclaimable, nil
}

type protectedPathGate struct{}

func (protectedPathGate) Name() string { return "protected_path" }

func (protectedPathGate) Check(in EvalInput, pol Policy) *types.BlockReason {
	clean := filepath.Clean(in.Path)
	if clean == "/" || clean == "." || len(clean) <= 3 {
		return &types.BlockReason{Code: "protected_root", Message: "refusing filesystem root"}
	}
	if pol.Home != "" && clean == pol.Home {
		return &types.BlockReason{Code: "protected_home", Message: "refusing user home directory"}
	}
	for _, p := range pol.ProtectedPaths {
		cp := filepath.Clean(p)
		if clean == cp || isWithin(cp, clean) {
			return &types.BlockReason{
				Code:    "protected_system_or_personal_path",
				Message: fmt.Sprintf("path falls under protected prefix %s", cp),
			}
		}
	}
	for _, ex := range pol.UserExcludes {
		if clean == ex || isWithin(ex, clean) {
			return &types.BlockReason{
				Code:    "excluded_by_config",
				Message: fmt.Sprintf("excluded by user config (%s)", ex),
			}
		}
	}
	return nil
}

type symlinkAndOwnerGate struct{}

func (symlinkAndOwnerGate) Name() string { return "symlink_and_owner" }

func (symlinkAndOwnerGate) Check(in EvalInput, pol Policy) *types.BlockReason {
	info, err := os.Lstat(in.Path)
	if err != nil {
		return &types.BlockReason{Code: "stat_failed", Message: err.Error()}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return &types.BlockReason{Code: "is_symlink", Message: "refusing symbolic link target"}
	}
	if in.TargetKind == "file" {
		if !info.Mode().IsRegular() {
			return &types.BlockReason{Code: "not_regular_file", Message: "file candidate is not a regular file"}
		}
	} else if !info.IsDir() {
		return &types.BlockReason{Code: "not_directory", Message: "candidate is not a directory"}
	}
	if pol.EnforceUIDMatch {
		ps := platform.FilePhysicalStat(info)
		if ps.HasUnixMeta && ps.UID != pol.CurrentUID {
			return &types.BlockReason{
				Code:    "foreign_owner",
				Message: fmt.Sprintf("owned by uid %d (current uid %d)", ps.UID, pol.CurrentUID),
			}
		}
	}
	return nil
}

type activeProcessGate struct{}

func (activeProcessGate) Name() string { return "active_process" }

func (activeProcessGate) Check(in EvalInput, pol Policy) *types.BlockReason {
	cleanPath := filepath.Clean(in.Path)
	cleanProj := ""
	if in.ProjectRoot != "" {
		cleanProj = filepath.Clean(in.ProjectRoot)
	}
	for _, proc := range pol.BusyProcesses {
		if strings.Contains(proc.Args, cleanPath) {
			return &types.BlockReason{
				Code:    "in_use_by_process",
				Message: fmt.Sprintf("referenced by running %s (pid %d)", proc.Command, proc.PID),
			}
		}
		if cleanProj != "" && strings.Contains(proc.Args, cleanProj) {
			return &types.BlockReason{
				Code:    "project_build_active",
				Message: fmt.Sprintf("parent project referenced by running %s (pid %d)", proc.Command, proc.PID),
			}
		}
	}
	return nil
}

type deliverableArchiveGate struct{}

func (deliverableArchiveGate) Name() string { return "deliverable_archive" }

func (deliverableArchiveGate) Check(in EvalInput, _ Policy) *types.BlockReason {
	if in.HasDeliverableArchive {
		return &types.BlockReason{
			Code:    "contains_deliverable_archive",
			Message: fmt.Sprintf("contains packaged archive/release artifact (%s)", in.ArchiveExample),
		}
	}
	return nil
}

// gitTrackedGate prevents deleting any directory or file that is tracked in an enclosing Git index.
type gitTrackedGate struct{}

func (gitTrackedGate) Name() string { return "git_tracked" }

type repoTrackedIndex struct {
	files map[string]bool
	dirs  map[string]bool
}

func (gitTrackedGate) Check(in EvalInput, pol Policy) *types.BlockReason {
	if pol.gitIndexCache == nil {
		return nil
	}
	repoRoot := findEnclosingGitRoot(in.Path, 5)
	if repoRoot == "" {
		return nil
	}
	idx := loadRepoTrackedIndex(pol.gitIndexCache, repoRoot)
	if idx == nil {
		return nil
	}
	rel, err := filepath.Rel(repoRoot, in.Path)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return nil
	}
	slashRel := filepath.ToSlash(rel)
	if in.TargetKind == "file" {
		if idx.files[slashRel] {
			return &types.BlockReason{
				Code:    "tracked_in_git",
				Message: fmt.Sprintf("file %s is tracked by Git in %s", slashRel, repoRoot),
			}
		}
		return nil
	}
	if idx.dirs[slashRel] {
		return &types.BlockReason{
			Code:    "tracked_in_git",
			Message: fmt.Sprintf("directory %s contains Git-tracked files in %s", slashRel, repoRoot),
		}
	}
	return nil
}

func findEnclosingGitRoot(target string, maxUp int) string {
	cur := filepath.Dir(filepath.Clean(target))
	for i := 0; i < maxUp; i++ {
		if _, err := os.Lstat(filepath.Join(cur, ".git")); err == nil {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return ""
}

func loadRepoTrackedIndex(cache *sync.Map, repoRoot string) *repoTrackedIndex {
	if v, ok := cache.Load(repoRoot); ok {
		if idx, ok2 := v.(*repoTrackedIndex); ok2 {
			return idx
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", "-C", repoRoot, "ls-files").Output()
	if err != nil {
		cache.Store(repoRoot, (*repoTrackedIndex)(nil))
		return nil
	}
	idx := &repoTrackedIndex{
		files: make(map[string]bool),
		dirs:  make(map[string]bool),
	}
	for _, rawLine := range bytes.Split(out, []byte("\n")) {
		f := strings.TrimSpace(string(rawLine))
		if f == "" {
			continue
		}
		idx.files[f] = true
		dir := f
		for {
			pos := strings.LastIndexByte(dir, '/')
			if pos <= 0 {
				break
			}
			dir = dir[:pos]
			if idx.dirs[dir] {
				break
			}
			idx.dirs[dir] = true
		}
	}
	cache.Store(repoRoot, idx)
	return idx
}

type nestedVCSGate struct{}

func (nestedVCSGate) Name() string { return "nested_vcs" }

func (nestedVCSGate) Check(in EvalInput, _ Policy) *types.BlockReason {
	if in.RootKind == "direct_tool_cache" {
		return nil
	}
	for _, gitDir := range in.NestedGitDirs {
		repoRoot := filepath.Dir(gitDir)
		dirty, unpushed := inspectGitRepoState(repoRoot)
		if dirty > 0 || unpushed > 0 {
			return &types.BlockReason{
				Code:    "dirty_or_unpushed_nested_git",
				Message: fmt.Sprintf("nested repo %s has dirty=%d unpushed=%d", repoRoot, dirty, unpushed),
			}
		}
	}
	return nil
}

func inspectGitRepoState(repoRoot string) (dirty int, unpushed int) {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	stOut, err := exec.CommandContext(ctx, "git", "-C", repoRoot, "status", "--porcelain").Output()
	if err == nil {
		for _, line := range bytes.Split(stOut, []byte("\n")) {
			trimmed := strings.TrimSpace(string(line))
			if trimmed == "" || strings.HasSuffix(trimmed, ".DS_Store") {
				continue
			}
			dirty++
		}
	}
	unpOut, err := exec.CommandContext(ctx, "git", "-C", repoRoot, "log", "--branches", "--not", "--remotes", "--oneline").Output()
	if err == nil {
		for _, line := range bytes.Split(unpOut, []byte("\n")) {
			if len(bytes.TrimSpace(line)) > 0 {
				unpushed++
			}
		}
	}
	return dirty, unpushed
}

func isWithin(parent, target string) bool {
	rel, err := filepath.Rel(parent, target)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}
