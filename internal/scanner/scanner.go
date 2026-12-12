package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"disksweep/internal/config"
	"disksweep/internal/platform"
	"disksweep/internal/rules"
	"disksweep/internal/safety"
	"disksweep/internal/types"
)

type Options struct {
	Roots          []types.RootInfo
	Engine         *rules.Engine
	UserConfig     config.UserConfig
	MinAge         time.Duration
	MinSizeBytes   int64
	IncludeDeps    bool
	Ecosystem      string
	StatusFilter   string
	Limit          int
	Workers        int
	MaxWalkDepth   int
}

type devIno struct {
	dev uint64
	ino uint64
}

type inodeTracker struct {
	shards [16]struct {
		mu  sync.Mutex
		set map[devIno]struct{}
	}
}

func newInodeTracker() *inodeTracker {
	t := &inodeTracker{}
	for i := range t.shards {
		t.shards[i].set = make(map[devIno]struct{})
	}
	return t
}

func (t *inodeTracker) claim(dev, ino uint64) bool {
	idx := (ino ^ (dev * 31)) & 15
	sh := &t.shards[idx]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	key := devIno{dev: dev, ino: ino}
	if _, exists := sh.set[key]; exists {
		return false
	}
	sh.set[key] = struct{}{}
	return true
}

type rawMatch struct {
	path        string
	rootKind    string
	projectRoot string
	rule        rules.Rule
	evidence    string
}

type treeMetrics struct {
	allocatedBytes int64
	apparentBytes  int64
	fileCount      int64
	newestMtime    int64
	hasArchive     bool
	archiveExample string
	nestedGitDirs  []string
	permErrors     int64
}

var skipTraversalDirs = map[string]bool{
	".git":             true,
	".hg":              true,
	".svn":             true,
	"_cleanup_staging": true,
	"SourcePackages":   true,
	".Trash":           true,
}

var deliverableExts = map[string]bool{
	".dmg":       true,
	".pkg":       true,
	".ipa":       true,
	".msi":       true,
	".apk":       true,
	".aab":       true,
	".xcarchive": true,
}

func Run(opts Options) (types.ScanReport, error) {
	started := time.Now()
	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0) * 4
		if workers < 8 {
			workers = 8
		}
		if workers > 64 {
			workers = 64
		}
	}
	maxDepth := opts.MaxWalkDepth
	if maxDepth <= 0 {
		maxDepth = 6
	}

	busyProcs := platform.SnapshotBusyBuildProcesses()
	pol := safety.NewPolicy(opts.UserConfig, opts.MinAge, opts.IncludeDeps, busyProcs)
	gates := safety.DefaultGates()
	curUID, enforceUID := platform.CurrentUID()

	var dirsVisited atomic.Int64
	var filesMeasured atomic.Int64
	var permErrors atomic.Int64

	sem := make(chan struct{}, workers)
	var matchesMu sync.Mutex
	var matches []rawMatch

	stagingAbs := ""
	if paths, err := config.ResolvePaths(); err == nil {
		stagingAbs = paths.StagingDir
	}

	var walkWG sync.WaitGroup
	var walkDir func(dir string, rootKind string, depth int, maxD int)
	walkDir = func(dir string, rootKind string, depth int, maxD int) {
		defer walkWG.Done()
		if stagingAbs != "" && (dir == stagingAbs || strings.HasPrefix(dir, stagingAbs+string(os.PathSeparator))) {
			return
		}
		dirsVisited.Add(1)

		sem <- struct{}{}
		entries, err := os.ReadDir(dir)
		<-sem
		if err != nil {
			if os.IsPermission(err) {
				permErrors.Add(1)
			}
			return
		}

		parentSet := make(map[string]bool, len(entries))
		for _, e := range entries {
			parentSet[e.Name()] = true
		}

		for _, entry := range entries {
			name := entry.Name()
			if entry.Type()&os.ModeSymlink != 0 || !entry.IsDir() {
				continue
			}
			if skipTraversalDirs[name] {
				continue
			}
			childPath := filepath.Join(dir, name)
			if stagingAbs != "" && childPath == stagingAbs {
				continue
			}

			// In shared /tmp roots, skip directories owned by other users right away.
			if rootKind == "transient_tmp" && enforceUID {
				if info, err := entry.Info(); err == nil {
					ps := platform.FilePhysicalStat(info)
					if ps.HasUnixMeta && ps.UID != curUID {
						continue
					}
				}
			}

			res := opts.Engine.Evaluate(childPath, name, rootKind, parentSet)
			if res.Matched {
				matchesMu.Lock()
				matches = append(matches, rawMatch{
					path:        childPath,
					rootKind:    rootKind,
					projectRoot: res.ProjectRoot,
					rule:        res.Rule,
					evidence:    res.Evidence,
				})
				matchesMu.Unlock()
				// Prune discovery recursion inside matched artifact tree.
				continue
			}

			if depth+1 < maxD {
				// Avoid descending into huge dependency trees when --include-deps is off and rule didn't match.
				if name == "node_modules" || name == ".venv" || name == "venv" || name == "Pods" || name == "vendor" {
					continue
				}
				walkWG.Add(1)
				go walkDir(childPath, rootKind, depth+1, maxD)
			}
		}
	}

	rootsScanned := 0
	for _, r := range opts.Roots {
		info, err := os.Lstat(r.Path)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		rootsScanned++
		rootMaxDepth := maxDepth
		switch r.Kind {
		case "transient_tmp":
			rootMaxDepth = 1
		case "system_cache":
			rootMaxDepth = 3
		}
		walkWG.Add(1)
		go walkDir(r.Path, r.Kind, 0, rootMaxDepth)
	}
	walkWG.Wait()

	// Deduplicate matched paths in case overlapping configs discovered the same directory.
	sort.Slice(matches, func(i, j int) bool { return matches[i].path < matches[j].path })
	deduped := make([]rawMatch, 0, len(matches))
	for _, m := range matches {
		if len(deduped) > 0 && (m.path == deduped[len(deduped)-1].path ||
			strings.HasPrefix(m.path, deduped[len(deduped)-1].path+string(os.PathSeparator))) {
			continue
		}
		deduped = append(deduped, m)
	}

	// Measure all matched artifact directories concurrently using worker pool + hardlink dedup.
	inodes := newInodeTracker()
	measured := make([]types.Candidate, len(deduped))
	keepMask := make([]bool, len(deduped))

	var measureWG sync.WaitGroup
	jobCh := make(chan int, len(deduped))
	for idx := range deduped {
		jobCh <- idx
	}
	close(jobCh)

	tzName := time.Now().Format("-07:00")
	for w := 0; w < workers; w++ {
		measureWG.Add(1)
		go func() {
			defer measureWG.Done()
			for idx := range jobCh {
				m := deduped[idx]
				tm := measureTree(m.path, inodes, &dirsVisited)
				filesMeasured.Add(tm.fileCount)
				permErrors.Add(tm.permErrors)

				minBytes := opts.MinSizeBytes
				if m.rule.MinSizeBytes > minBytes {
					minBytes = m.rule.MinSizeBytes
				}
				if tm.allocatedBytes < minBytes {
					continue
				}

				newest := tm.newestMtime
				if newest == 0 {
					if fi, err := os.Lstat(m.path); err == nil {
						newest = fi.ModTime().Unix()
					}
				}
				ageSec := pol.NowUnix - newest
				if ageSec < 0 {
					ageSec = 0
				}

				status, statusTag, blocks := safety.Evaluate(safety.EvalInput{
					Path:                  m.path,
					ProjectRoot:           m.projectRoot,
					Tier:                  m.rule.Tier,
					NewestMtime:           newest,
					HasDeliverableArchive: tm.hasArchive,
					ArchiveExample:        tm.archiveExample,
					NestedGitDirs:         tm.nestedGitDirs,
				}, pol, gates)

				fp := ComputeCandidateFingerprint(m.path, m.rule.ID, tm.allocatedBytes, newest)
				candID := ComputeShortID(m.path)
				newestStr := ""
				if newest > 0 {
					newestStr = time.Unix(newest, 0).Local().Format("2006-01-02 15:04:05")
				}

				measured[idx] = types.Candidate{
					ID:             candID,
					Path:           m.path,
					ProjectRoot:    m.projectRoot,
					RuleID:         m.rule.ID,
					RuleName:       m.rule.Name,
					Ecosystem:      m.rule.Ecosystem,
					Tier:           m.rule.Tier,
					AllocatedBytes: tm.allocatedBytes,
					AllocatedHuman: types.HumanBytes(tm.allocatedBytes),
					ApparentBytes:  tm.apparentBytes,
					FileCount:      tm.fileCount,
					NewestMtime:    newest,
					NewestTime:     newestStr,
					NewestTimeTZ:   tzName,
					AgeSeconds:     ageSec,
					AgeHuman:       types.HumanAge(ageSec),
					Status:         status,
					StatusTag:      statusTag,
					Blocks:         blocks,
					Fingerprint:    fp,
				}
				keepMask[idx] = true
			}
		}()
	}
	measureWG.Wait()

	allCandidates := make([]types.Candidate, 0, len(deduped))
	for idx, ok := range keepMask {
		if !ok {
			continue
		}
		c := measured[idx]
		if opts.Ecosystem != "" && !strings.EqualFold(c.Ecosystem, opts.Ecosystem) {
			continue
		}
		if opts.StatusFilter != "" && !strings.EqualFold(string(c.Status), opts.StatusFilter) {
			continue
		}
		allCandidates = append(allCandidates, c)
	}

	// Sort largest allocated_bytes first (tie-break by path for deterministic output).
	sort.Slice(allCandidates, func(i, j int) bool {
		if allCandidates[i].AllocatedBytes != allCandidates[j].AllocatedBytes {
			return allCandidates[i].AllocatedBytes > allCandidates[j].AllocatedBytes
		}
		return allCandidates[i].Path < allCandidates[j].Path
	})

	summary, planID := summarizeCandidates(allCandidates)

	returned := allCandidates
	if opts.Limit > 0 && len(returned) > opts.Limit {
		returned = returned[:opts.Limit]
		summary.Truncated = true
	}
	summary.ReturnedCandidates = len(returned)

	diskPath := "/"
	if len(opts.Roots) > 0 {
		diskPath = opts.Roots[0].Path
	} else if home, err := os.UserHomeDir(); err == nil && home != "" {
		diskPath = home
	}
	du, _ := platform.GetDiskUsage(diskPath)

	durMs := time.Since(started).Milliseconds()
	return types.ScanReport{
		PlanID:    planID,
		MinAgeSec: int64(opts.MinAge.Seconds()),
		MinAge:    types.HumanAge(int64(opts.MinAge.Seconds())),
		Disk:      du,
		Roots:     opts.Roots,
		Coverage: types.ScanCoverage{
			RootsRequested:   len(opts.Roots),
			RootsScanned:     rootsScanned,
			DirsVisited:      dirsVisited.Load(),
			FilesMeasured:    filesMeasured.Load(),
			PermissionErrors: permErrors.Load(),
			DurationMs:       durMs,
		},
		Summary:    summary,
		Candidates: returned,
	}, nil
}

// MeasureSingleTree re-measures a single directory right before write operations.
func MeasureSingleTree(rootPath string) (allocatedBytes int64, newestMtime int64, hasArchive bool, err error) {
	info, err := os.Lstat(rootPath)
	if err != nil {
		return 0, 0, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return 0, 0, false, fmt.Errorf("not a regular directory: %s", rootPath)
	}
	var dummy atomic.Int64
	tm := measureTree(rootPath, newInodeTracker(), &dummy)
	if tm.newestMtime == 0 {
		tm.newestMtime = info.ModTime().Unix()
	}
	return tm.allocatedBytes, tm.newestMtime, tm.hasArchive, nil
}

func measureTree(rootPath string, inodes *inodeTracker, dirsVisited *atomic.Int64) treeMetrics {
	var tm treeMetrics
	stack := []string{rootPath}

	for len(stack) > 0 {
		curr := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		dirsVisited.Add(1)

		entries, err := os.ReadDir(curr)
		if err != nil {
			if os.IsPermission(err) {
				tm.permErrors++
			}
			continue
		}

		for _, entry := range entries {
			name := entry.Name()
			typ := entry.Type()
			if typ&os.ModeSymlink != 0 {
				continue
			}
			full := filepath.Join(curr, name)

			if typ.IsDir() {
				if name == ".git" {
					tm.nestedGitDirs = append(tm.nestedGitDirs, full)
					continue
				}
				ext := strings.ToLower(filepath.Ext(name))
				if deliverableExts[ext] && !tm.hasArchive && !isThirdPartyFixtureSubpath(rootPath, full) {
					tm.hasArchive = true
					tm.archiveExample = name
				}
				stack = append(stack, full)
				continue
			}

			info, err := entry.Info()
			if err != nil {
				continue
			}
			ps := platform.FilePhysicalStat(info)
			if ps.HasUnixMeta && ps.Nlink > 1 && ps.Ino != 0 {
				if !inodes.claim(ps.Dev, ps.Ino) {
					continue
				}
			}
			tm.allocatedBytes += ps.AllocatedBytes
			tm.apparentBytes += ps.ApparentBytes
			tm.fileCount++

			if name != ".DS_Store" && !strings.EqualFold(name, "Thumbs.db") {
				mt := info.ModTime().Unix()
				if mt > tm.newestMtime {
					tm.newestMtime = mt
				}
			}

			if !tm.hasArchive {
				low := strings.ToLower(name)
				ext := filepath.Ext(low)
				if (deliverableExts[ext] || low == "receipt.json") && !isThirdPartyFixtureSubpath(rootPath, full) {
					tm.hasArchive = true
					tm.archiveExample = name
				}
			}
		}
	}
	return tm
}

func summarizeCandidates(all []types.Candidate) (types.ScanSummary, string) {
	var sum types.ScanSummary
	sum.TotalCandidates = len(all)

	ecoMap := make(map[string]*types.EcosystemStat)
	var reclaimableFPs []string

	for _, c := range all {
		sum.TotalDiscoveredBytes += c.AllocatedBytes
		es, ok := ecoMap[c.Ecosystem]
		if !ok {
			es = &types.EcosystemStat{Ecosystem: c.Ecosystem}
			ecoMap[c.Ecosystem] = es
		}
		es.Count++
		es.AllocatedBytes += c.AllocatedBytes

		switch c.Status {
		case types.StatusReclaimable:
			sum.ReclaimableCount++
			sum.ReclaimableBytes += c.AllocatedBytes
			es.ReclaimableBytes += c.AllocatedBytes
			reclaimableFPs = append(reclaimableFPs, c.Fingerprint)
		case types.StatusActive:
			sum.ActiveRecentCount++
			sum.ActiveRecentBytes += c.AllocatedBytes
		case types.StatusOptInDeps:
			sum.OptInDepsCount++
			sum.OptInDepsBytes += c.AllocatedBytes
		case types.StatusBlocked:
			sum.BlockedCount++
			sum.BlockedBytes += c.AllocatedBytes
		}
	}

	sum.ReclaimableHuman = types.HumanBytes(sum.ReclaimableBytes)
	sum.ActiveRecentHuman = types.HumanBytes(sum.ActiveRecentBytes)
	sum.OptInDepsHuman = types.HumanBytes(sum.OptInDepsBytes)
	sum.BlockedHuman = types.HumanBytes(sum.BlockedBytes)
	sum.TotalDiscoveredHuman = types.HumanBytes(sum.TotalDiscoveredBytes)

	ecos := make([]types.EcosystemStat, 0, len(ecoMap))
	for _, es := range ecoMap {
		es.AllocatedHuman = types.HumanBytes(es.AllocatedBytes)
		es.ReclaimableHuman = types.HumanBytes(es.ReclaimableBytes)
		ecos = append(ecos, *es)
	}
	sort.Slice(ecos, func(i, j int) bool {
		if ecos[i].AllocatedBytes != ecos[j].AllocatedBytes {
			return ecos[i].AllocatedBytes > ecos[j].AllocatedBytes
		}
		return ecos[i].Ecosystem < ecos[j].Ecosystem
	})
	sum.ByEcosystem = ecos

	sort.Strings(reclaimableFPs)
	planID := computeHash12(strings.Join(reclaimableFPs, "|"))
	return sum, planID
}

func ComputeCandidateFingerprint(path, ruleID string, allocatedBytes, newestMtime int64) string {
	payload, _ := json.Marshal(struct {
		Allocated int64  `json:"a"`
		Mtime     int64  `json:"m"`
		Path      string `json:"p"`
		Rule      string `json:"r"`
	}{
		Allocated: allocatedBytes,
		Mtime:     newestMtime,
		Path:      filepath.Clean(path),
		Rule:      ruleID,
	})
	return computeHash12(string(payload))
}

func ComputeShortID(path string) string {
	return computeHash12(filepath.Clean(path))
}

func computeHash12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func isThirdPartyFixtureSubpath(rootPath, fullPath string) bool {
	rel, err := filepath.Rel(rootPath, fullPath)
	if err != nil {
		return false
	}
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		switch strings.ToLower(seg) {
		case "sourcepackages", "checkouts", "tests", "testdata", "fixtures", "resources":
			return true
		}
	}
	return false
}
