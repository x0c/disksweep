package types

import (
	"fmt"
	"math"
	"time"
)

// Exit codes strictly match the agent-friendly-cli P0 standard:
// 0=success, 1=general, 2=usage, 3=not_found, 4=permission/safety, 5=conflict, 6=partial.
const (
	ExitSuccess       = 0
	ExitGeneral       = 1
	ExitUsage         = 2
	ExitNotFound      = 3
	ExitSafetyBlocked = 4
	ExitConflict      = 5
	ExitPartial       = 6
)

const (
	ErrInvalidArgument  = "invalid_argument"
	ErrNotFound         = "not_found"
	ErrPlanRequired     = "plan_required"
	ErrSafetyBlocked    = "safety_blocked"
	ErrPlanMismatch     = "plan_mismatch"
	ErrOutputExists     = "output_exists"
	ErrRuleValidation   = "rule_validation_failed"
	ErrAuditChainBroken = "audit_chain_broken"
	ErrWriteFailed      = "write_failed"
	ErrInternal         = "internal_error"
)

func ExitCodeForError(code string) int {
	switch code {
	case ErrInvalidArgument, ErrPlanRequired, ErrRuleValidation:
		return ExitUsage
	case ErrNotFound:
		return ExitNotFound
	case ErrSafetyBlocked:
		return ExitSafetyBlocked
	case ErrPlanMismatch, ErrOutputExists:
		return ExitConflict
	default:
		return ExitGeneral
	}
}

type Envelope struct {
	OK    bool       `json:"ok"`
	Data  any        `json:"data"`
	Error *ErrorBody `json:"error"`
	Meta  Meta       `json:"meta"`
}

type ErrorBody struct {
	Code         string         `json:"code"`
	Retryable    bool           `json:"retryable"`
	Message      string         `json:"message"`
	Hint         string         `json:"hint,omitempty"`
	Context      map[string]any `json:"context,omitempty"`
	NextCommands []string       `json:"next_commands,omitempty"`
}

type Meta struct {
	Version    string `json:"version"`
	Commit     string `json:"commit,omitempty"`
	DurationMs int64  `json:"duration_ms,omitempty"`
	Partial    bool   `json:"partial,omitempty"`
}

type Tier string

const (
	TierSafe          Tier = "safe"
	TierReinstallable Tier = "reinstallable"
	TierReview        Tier = "review"
)

type CleanMode string

const (
	ModeStage     CleanMode = "stage"
	ModeTrash     CleanMode = "trash"
	ModePermanent CleanMode = "permanent"
)

type CandidateStatus string

const (
	StatusReclaimable CandidateStatus = "reclaimable"
	StatusActive      CandidateStatus = "active_recent"
	StatusOptInDeps   CandidateStatus = "opt_in_deps"
	StatusBlocked     CandidateStatus = "blocked"
)

type BlockReason struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type DiskUsage struct {
	Path        string  `json:"path"`
	TotalBytes  uint64  `json:"total_bytes"`
	FreeBytes   uint64  `json:"free_bytes"`
	UsedBytes   uint64  `json:"used_bytes"`
	FreeHuman   string  `json:"free_human"`
	TotalHuman  string  `json:"total_human"`
	UsedPercent float64 `json:"used_percent"`
}

type RootInfo struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`   // workspace | system_cache | global_pkg_cache | transient_tmp | custom
	Source string `json:"source"` // auto | config | flag
}

type ScanCoverage struct {
	RootsRequested   int   `json:"roots_requested"`
	RootsScanned     int   `json:"roots_scanned"`
	DirsVisited      int64 `json:"dirs_visited"`
	FilesMeasured    int64 `json:"files_measured"`
	PermissionErrors int64 `json:"permission_errors"`
	DurationMs       int64 `json:"duration_ms"`
}

type EcosystemStat struct {
	Ecosystem        string `json:"ecosystem"`
	Count            int    `json:"count"`
	AllocatedBytes   int64  `json:"allocated_bytes"`
	AllocatedHuman   string `json:"allocated_human"`
	ReclaimableBytes int64  `json:"reclaimable_bytes"`
	ReclaimableHuman string `json:"reclaimable_human"`
}

type ScanSummary struct {
	TotalCandidates      int             `json:"total_candidates"`
	ReturnedCandidates   int             `json:"returned_candidates"`
	OmittedCandidates    int             `json:"omitted_candidates,omitempty"`
	Truncated            bool            `json:"truncated"`
	ReclaimableCount     int             `json:"reclaimable_count"`
	ReclaimableBytes     int64           `json:"reclaimable_bytes"`
	ReclaimableHuman     string          `json:"reclaimable_human"`
	ActiveRecentCount    int             `json:"active_recent_count"`
	ActiveRecentBytes    int64           `json:"active_recent_bytes"`
	ActiveRecentHuman    string          `json:"active_recent_human"`
	OptInDepsCount       int             `json:"opt_in_deps_count"`
	OptInDepsBytes       int64           `json:"opt_in_deps_bytes"`
	OptInDepsHuman       string          `json:"opt_in_deps_human"`
	BlockedCount         int             `json:"blocked_count"`
	BlockedBytes         int64           `json:"blocked_bytes"`
	BlockedHuman         string          `json:"blocked_human"`
	TotalDiscoveredBytes int64           `json:"total_discovered_bytes"`
	TotalDiscoveredHuman string          `json:"total_discovered_human"`
	ByEcosystem          []EcosystemStat `json:"by_ecosystem,omitempty"`
}

type Candidate struct {
	ID             string          `json:"id"`
	Path           string          `json:"path"`
	TargetKind     string          `json:"target_kind,omitempty"` // dir (default, omitted) | file
	ProjectRoot    string          `json:"project_root,omitempty"`
	RuleID         string          `json:"rule_id"`
	RuleName       string          `json:"rule_name,omitempty"`
	Ecosystem      string          `json:"ecosystem"`
	Tier           Tier            `json:"tier"`
	AllocatedBytes int64           `json:"allocated_bytes"`
	AllocatedHuman string          `json:"allocated_human"`
	ApparentBytes  int64           `json:"apparent_bytes,omitempty"`
	FileCount      int64           `json:"file_count"`
	NewestMtime    int64           `json:"newest_mtime"`
	NewestTime     string          `json:"newest_time"`
	AgeSeconds     int64           `json:"age_seconds"`
	AgeHuman       string          `json:"age_human"`
	Status         CandidateStatus `json:"status"`
	Blocks         []BlockReason   `json:"blocks,omitempty"`
	Evidence       string          `json:"evidence,omitempty"`
	Fingerprint    string          `json:"fingerprint"`
}

type ScanReport struct {
	PlanID     string         `json:"plan_id"`
	Timezone   string         `json:"timezone"`
	MinAgeSec  int64          `json:"min_age_seconds"`
	MinAge     string         `json:"min_age"`
	OutFile    string         `json:"out_file,omitempty"`
	Disk       DiskUsage      `json:"disk"`
	Roots      []RootInfo     `json:"roots,omitempty"`
	Coverage   ScanCoverage   `json:"coverage"`
	Summary    ScanSummary    `json:"summary"`
	Candidates []Candidate    `json:"candidates,omitempty"`
	Hints      map[string]any `json:"hints,omitempty"`
	Warnings   []string       `json:"warnings,omitempty"`
}

type PlanItem struct {
	ID             string `json:"id"`
	Path           string `json:"path"`
	TargetKind     string `json:"target_kind,omitempty"`
	ProjectRoot    string `json:"project_root,omitempty"`
	RuleID         string `json:"rule_id"`
	Ecosystem      string `json:"ecosystem"`
	AllocatedBytes int64  `json:"allocated_bytes"`
	NewestMtime    int64  `json:"newest_mtime"`
	Fingerprint    string `json:"fingerprint"`
}

type PlanRecord struct {
	PlanID      string     `json:"plan_id"`
	CreatedAt   string     `json:"created_at"`
	CreatedUnix int64      `json:"created_unix"`
	MinAgeSec   int64      `json:"min_age_seconds"`
	IncludeDeps bool       `json:"include_deps"`
	ItemCount   int        `json:"item_count"`
	TotalBytes  int64      `json:"total_bytes"`
	TotalHuman  string     `json:"total_human"`
	Items       []PlanItem `json:"items"`
}

type CleanItemOutcome struct {
	Path           string `json:"path"`
	RuleID         string `json:"rule_id"`
	Action         string `json:"action"` // staged | trashed | deleted | dry_run | skipped | failed
	Destination    string `json:"destination,omitempty"`
	AllocatedBytes int64  `json:"allocated_bytes,omitempty"`
	AllocatedHuman string `json:"allocated_human,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

type CleanReport struct {
	Status         string             `json:"status"` // applied | unchanged | dry_run | partial
	RunID          string             `json:"run_id"`
	PlanID         string             `json:"plan_id"`
	Mode           CleanMode          `json:"mode"`
	DryRun         bool               `json:"dry_run"`
	StagingDir     string             `json:"staging_dir,omitempty"`
	ProcessedCount int                `json:"processed_count"`
	SkippedCount   int                `json:"skipped_count"`
	FailedCount    int                `json:"failed_count"`
	EstimatedBytes int64              `json:"estimated_bytes"`
	EstimatedHuman string             `json:"estimated_human"`
	DiskFreeBefore uint64             `json:"disk_free_before"`
	DiskFreeAfter  uint64             `json:"disk_free_after"`
	DiskDeltaBytes int64              `json:"disk_delta_bytes"`
	DiskDeltaHuman string             `json:"disk_delta_human"`
	RestoreCommand string             `json:"restore_command,omitempty"`
	Outcomes       []CleanItemOutcome `json:"outcomes,omitempty"`
}

type StagedItem struct {
	ID             string `json:"id"`
	OriginalPath   string `json:"original_path"`
	StagedPath     string `json:"staged_path"`
	TargetKind     string `json:"target_kind,omitempty"`
	RuleID         string `json:"rule_id"`
	AllocatedBytes int64  `json:"allocated_bytes"`
}

type StagingManifest struct {
	RunID       string       `json:"run_id"`
	PlanID      string       `json:"plan_id"`
	CreatedAt   string       `json:"created_at"`
	CreatedUnix int64        `json:"created_unix"`
	StagingDir  string       `json:"staging_dir"`
	TotalBytes  int64        `json:"total_bytes"`
	TotalHuman  string       `json:"total_human"`
	Restored    bool         `json:"restored"`
	Items       []StagedItem `json:"items"`
}

type AuditEntry struct {
	Seq            int    `json:"seq"`
	Timestamp      string `json:"timestamp"`
	RunID          string `json:"run_id"`
	PlanID         string `json:"plan_id"`
	Action         string `json:"action"` // clean | restore | purge_staging
	Mode           string `json:"mode"`
	ItemCount      int    `json:"item_count"`
	BytesAffected  int64  `json:"bytes_affected"`
	DiskFreeBefore uint64 `json:"disk_free_before"`
	DiskFreeAfter  uint64 `json:"disk_free_after"`
	PrevHash       string `json:"prev_hash"`
	Hash           string `json:"hash"`
}

func HumanBytes(b int64) string {
	sign := ""
	if b < 0 {
		sign = "-"
		if b == math.MinInt64 {
			b = math.MaxInt64
		} else {
			b = -b
		}
	}
	return sign + HumanUintBytes(uint64(b))
}

func HumanUintBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit && exp < 4; n /= unit {
		div *= unit
		exp++
	}
	units := []string{"KiB", "MiB", "GiB", "TiB", "PiB"}
	return fmt.Sprintf("%.1f %s", float64(b)/float64(div), units[exp])
}

func HumanAge(sec int64) string {
	if sec < 60 {
		return fmt.Sprintf("%ds", sec)
	}
	if sec < 3600 {
		return fmt.Sprintf("%dm", sec/60)
	}
	if sec < 86400 {
		return fmt.Sprintf("%.1fh", float64(sec)/3600.0)
	}
	return fmt.Sprintf("%.1fd", float64(sec)/86400.0)
}

func ParseDurationHuman(raw string) (time.Duration, error) {
	if raw == "" || raw == "0" {
		return 0, nil
	}
	if len(raw) > 1 && (raw[len(raw)-1] == 'd' || raw[len(raw)-1] == 'D') {
		var days float64
		if _, err := fmt.Sscanf(raw[:len(raw)-1], "%f", &days); err == nil && days >= 0 {
			return time.Duration(days * float64(24*time.Hour)), nil
		}
	}
	return time.ParseDuration(raw)
}
