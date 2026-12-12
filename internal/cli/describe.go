package cli

import (
	"sort"
	"strings"
)

type FlagSpec struct {
	Name        string   `json:"name"`
	Aliases     []string `json:"aliases,omitempty"`
	Type        string   `json:"type"`
	Default     string   `json:"default,omitempty"`
	Description string   `json:"description"`
}

type CommandSpec struct {
	Name        string     `json:"name"`
	Aliases     []string   `json:"aliases,omitempty"`
	Risk        string     `json:"risk"` // read | write_local
	Summary     string     `json:"summary"`
	Subcommands []string   `json:"subcommands,omitempty"`
	Flags       []FlagSpec `json:"flags,omitempty"`
	Examples    []string   `json:"examples"`
}

func CommandCatalog() []CommandSpec {
	scanFlags := []FlagSpec{
		{Name: "--roots", Aliases: []string{"--root", "--path"}, Type: "string", Description: "Comma-separated directories to scan (default: auto-discover workspaces & caches)"},
		{Name: "--min-age", Aliases: []string{"--age", "--older-than"}, Type: "duration", Default: "72h", Description: "Minimum quiet age of internal files before marking reclaimable"},
		{Name: "--min-size", Type: "bytes", Default: "1MB", Description: "Minimum allocated size to report (e.g. 0, 512KB, 10MB)"},
		{Name: "--include-deps", Type: "bool", Default: "false", Description: "Include reinstallable dependency/package caches (node_modules, .venv, Pods, uv, npm)"},
		{Name: "--no-system-caches", Type: "bool", Default: "false", Description: "Scan project workspaces only, skipping OS/toolchain cache directories"},
		{Name: "--ecosystem", Type: "string", Description: "Filter by ecosystem (rust, apple-xcode, swift, node, python, jvm, go, testing, ...)"},
		{Name: "--status", Type: "string", Description: "Filter by status (reclaimable, active_recent, opt_in_deps, blocked)"},
		{Name: "--limit", Aliases: []string{"--top", "-n"}, Type: "int", Default: "50", Description: "Maximum candidates returned (0 = unlimited)"},
		{Name: "--summary", Type: "bool", Default: "false", Description: "Return disk, coverage, and ecosystem summary only (omit candidate array)"},
		{Name: "--verbose", Type: "bool", Default: "false", Description: "Include rule names, apparent bytes, and match evidence per candidate"},
		{Name: "--workers", Type: "int", Default: "auto", Description: "Concurrent scanner worker count"},
		{Name: "--max-depth", Type: "int", Default: "6", Description: "Maximum workspace recursion depth"},
		{Name: "--rules", Type: "path", Description: "Additional custom rule JSON/JSONC file"},
		{Name: "--out", Type: "path", Description: "Atomically write full JSON report to file (refuses symlinks; requires --force to overwrite)"},
		{Name: "--force", Type: "bool", Default: "false", Description: "Allow --out to overwrite an existing regular file"},
	}

	return []CommandSpec{
		{
			Name:     "scan",
			Aliases:  []string{"check"},
			Risk:     "read",
			Summary:  "Autonomously discover workspaces & toolchain caches, classify build artifacts, and report space.",
			Flags:    append(scanFlags, FlagSpec{Name: "--save-plan", Type: "bool", Default: "false", Description: "Persist fingerprinted plan for disksweep clean --plan"}),
			Examples: []string{"disksweep scan", "disksweep scan --summary --json", "disksweep scan --min-age 24h --include-deps"},
		},
		{
			Name:     "plan",
			Risk:     "write_local",
			Summary:  "Scan and save a fingerprinted read-before-write cleanup plan in ~/.config/disksweep/plans/.",
			Flags:    scanFlags,
			Examples: []string{"disksweep plan --min-age 72h", "disksweep plan --roots ~/Projects --json"},
		},
		{
			Name:    "clean",
			Risk:    "write_local",
			Summary: "Reclaim caches via reversible staging (default), OS Trash, or permanent deletion with pre-flight optimistic lock.",
			Flags: []FlagSpec{
				{Name: "--plan", Type: "string", Description: "Fingerprinted plan ID from 'disksweep plan' (required for non-interactive permanent delete)"},
				{Name: "--mode", Type: "enum", Default: "stage", Description: "Cleanup mode: stage (reversible), trash (OS Trash), or permanent"},
				{Name: "--dry-run", Type: "bool", Default: "false", Description: "Strictly read-only simulation with identical output shape"},
				{Name: "--yes", Type: "bool", Default: "false", Description: "Skip interactive confirmation prompt"},
				{Name: "--only-rules", Aliases: []string{"--rule"}, Type: "string", Description: "Comma-separated rule IDs to execute"},
				{Name: "--roots", Aliases: []string{"--root", "--path"}, Type: "string", Description: "Comma-separated roots when scanning live without --plan"},
				{Name: "--min-age", Aliases: []string{"--age", "--older-than"}, Type: "duration", Default: "72h", Description: "Minimum quiet age when scanning live"},
				{Name: "--include-deps", Type: "bool", Default: "false", Description: "Include reinstallable dependency/package caches"},
				{Name: "--no-system-caches", Type: "bool", Default: "false", Description: "Skip OS/toolchain cache directories"},
				{Name: "--rules", Type: "path", Description: "Additional custom rule JSON/JSONC file"},
			},
			Examples: []string{"disksweep clean --dry-run", "disksweep clean --plan 95af05f36c71 --mode stage", "disksweep clean --plan 95af05f36c71 --mode trash"},
		},
		{
			Name:     "restore",
			Risk:     "write_local",
			Summary:  "Atomically restore all items from a staged cleanup run back to their original paths (idempotent).",
			Examples: []string{"disksweep restore run-20261212-213000-a1b2c3"},
		},
		{
			Name:        "staging",
			Risk:        "write_local",
			Summary:     "List staged cleanup runs or permanently purge confirmed staging directories.",
			Subcommands: []string{"list (alias: ls)", "purge <run_id>|--all"},
			Examples:    []string{"disksweep staging list", "disksweep staging purge --all"},
		},
		{
			Name:        "rules",
			Risk:        "read",
			Summary:     "List loaded rules, explain directory/file classification evidence, validate custom JSONC rules, or scaffold a template.",
			Subcommands: []string{"list (alias: ls)", "explain <path>", "validate <file>", "template", "init-custom"},
			Examples:    []string{"disksweep rules list", "disksweep rules explain ./target", "disksweep rules validate ~/.config/disksweep/rules.d/custom.jsonc"},
		},
		{
			Name:        "audit",
			Risk:        "read",
			Summary:     "List or cryptographically verify the append-only SHA-256 hash-chained audit ledger.",
			Subcommands: []string{"list (alias: ls)", "verify"},
			Examples:    []string{"disksweep audit list", "disksweep audit verify"},
		},
		{
			Name:     "doctor",
			Risk:     "read",
			Summary:  "Check config, loaded rules, discovered roots, disk health, active compiler processes, and audit chain integrity.",
			Examples: []string{"disksweep doctor", "disksweep doctor --json"},
		},
		{
			Name:     "describe",
			Risk:     "read",
			Summary:  "Print machine-readable command, flag, risk-level, and exit-code contract metadata.",
			Examples: []string{"disksweep describe --json", "disksweep describe clean --json"},
		},
		{
			Name:     "schema",
			Risk:     "read",
			Summary:  "Print JSON Schema for custom rule files (~/.config/disksweep/rules.d/*.jsonc).",
			Examples: []string{"disksweep schema"},
		},
		{
			Name:     "version",
			Risk:     "read",
			Summary:  "Print binary version, commit hash, Go toolchain, and platform.",
			Examples: []string{"disksweep version --json"},
		},
	}
}

func SuggestSimilar(input string, candidates []string) []string {
	low := strings.ToLower(strings.TrimSpace(input))
	if low == "" {
		return nil
	}
	type scored struct {
		name  string
		score int
	}
	var matches []scored
	for _, c := range candidates {
		cl := strings.ToLower(c)
		d := levenshtein(low, cl)
		if strings.HasPrefix(cl, low) || strings.HasPrefix(low, cl) || strings.Contains(cl, low) {
			matches = append(matches, scored{name: c, score: d})
			continue
		}
		if d <= 3 {
			matches = append(matches, scored{name: c, score: d + 1})
		}
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].score != matches[j].score {
			return matches[i].score < matches[j].score
		}
		return matches[i].name < matches[j].name
	})
	out := make([]string, 0, 3)
	for i := 0; i < len(matches) && i < 3; i++ {
		out = append(out, matches[i].name)
	}
	return out
}

func levenshtein(a, b string) int {
	if a == b {
		return 0
	}
	if len(a) == 0 {
		return len(b)
	}
	if len(b) == 0 {
		return len(a)
	}
	prev := make([]int, len(b)+1)
	for j := 0; j <= len(b); j++ {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		curr := make([]int, len(b)+1)
		curr[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 0
			if a[i-1] != b[j-1] {
				cost = 1
			}
			ins := curr[j-1] + 1
			del := prev[j] + 1
			sub := prev[j-1] + cost
			m := ins
			if del < m {
				m = del
			}
			if sub < m {
				m = sub
			}
			curr[j] = m
		}
		prev = curr
	}
	return prev[len(b)]
}
