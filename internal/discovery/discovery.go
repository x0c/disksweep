package discovery

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/x0c/disksweep/internal/config"
	"github.com/x0c/disksweep/internal/platform"
	"github.com/x0c/disksweep/internal/types"
)

var commonWorkspaceNames = []string{
	"Codes",
	"Code",
	"Projects",
	"Repos",
	"Workspace",
	"Workspaces",
	"Developer",
	"dev",
	"src",
	"GitHub",
	"GitLab",
	"Bitbucket",
	"work",
}

var skipHomeTopDirs = map[string]bool{
	"applications": true,
	"appdata":      true,
	"desktop":      true,
	"documents":    true,
	"downloads":    true,
	"dropbox":      true,
	"google drive": true,
	"icloud drive": true,
	"library":      true,
	"movies":       true,
	"music":        true,
	"onedrive":     true,
	"pictures":     true,
	"public":       true,
	"videos":       true,
}

var projectIndicatorFiles = []string{
	".git",
	"Cargo.toml",
	"go.mod",
	"package.json",
	"Package.swift",
	"project.yml",
	"pom.xml",
	"build.gradle",
	"build.gradle.kts",
	"CMakeLists.txt",
	"pyproject.toml",
	"pubspec.yaml",
	"mix.exs",
	"build.zig",
}

// DiscoverRoots resolves scan roots from explicit CLI flags, user config, or autonomous machine discovery.
func DiscoverRoots(flagRoots []string, cfg config.UserConfig, includeSystemCaches bool) []types.RootInfo {
	var raw []types.RootInfo

	if len(flagRoots) > 0 {
		for _, r := range flagRoots {
			for _, part := range strings.Split(r, ",") {
				trimmed := strings.TrimSpace(part)
				if trimmed == "" {
					continue
				}
				expanded := config.ExpandHome(trimmed)
				if abs, err := filepath.Abs(expanded); err == nil {
					raw = append(raw, types.RootInfo{Path: abs, Kind: "custom", Source: "flag"})
				}
			}
		}
		return deduplicateRoots(raw)
	}

	home, _ := os.UserHomeDir()
	if home != "" {
		// 1. Standard named workspace directories under $HOME
		knownSet := make(map[string]bool)
		for _, name := range commonWorkspaceNames {
			knownSet[strings.ToLower(name)] = true
			candidate := filepath.Join(home, name)
			if isRealDir(candidate) {
				raw = append(raw, types.RootInfo{Path: candidate, Kind: "workspace", Source: "auto"})
			}
		}

		// 2. Heuristic top-level $HOME directories containing repositories or project manifests
		if entries, err := os.ReadDir(home); err == nil {
			for _, e := range entries {
				name := e.Name()
				if strings.HasPrefix(name, ".") || !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
					continue
				}
				low := strings.ToLower(name)
				if knownSet[low] || skipHomeTopDirs[low] {
					continue
				}
				full := filepath.Join(home, name)
				if looksLikeWorkspaceOrRepo(full) {
					raw = append(raw, types.RootInfo{Path: full, Kind: "workspace", Source: "auto"})
				}
			}
		}
	}

	// 3. Configured extra roots
	for _, r := range cfg.ExtraRoots {
		expanded := config.ExpandHome(r)
		if abs, err := filepath.Abs(expanded); err == nil && isRealDir(abs) {
			raw = append(raw, types.RootInfo{Path: abs, Kind: "workspace", Source: "config"})
		}
	}

	// 4. OS & toolchain cache roots
	if includeSystemCaches {
		raw = append(raw, platform.DefaultSystemCacheRoots(home)...)
	}

	return deduplicateRoots(raw)
}

func looksLikeWorkspaceOrRepo(dir string) bool {
	if hasProjectMarker(dir) {
		return true
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	repoChildren := 0
	checked := 0
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		checked++
		if checked > 25 {
			break
		}
		if hasProjectMarker(filepath.Join(dir, e.Name())) {
			repoChildren++
			if repoChildren >= 1 {
				return true
			}
		}
	}
	return false
}

func hasProjectMarker(dir string) bool {
	for _, m := range projectIndicatorFiles {
		if _, err := os.Lstat(filepath.Join(dir, m)); err == nil {
			return true
		}
	}
	return false
}

func isRealDir(p string) bool {
	info, err := os.Lstat(p)
	return err == nil && info.IsDir() && (info.Mode()&os.ModeSymlink == 0)
}

// deduplicateRoots removes missing directories and drops any root already covered by an ancestor root of the same kind.
func deduplicateRoots(in []types.RootInfo) []types.RootInfo {
	valid := make([]types.RootInfo, 0, len(in))
	for _, r := range in {
		clean := filepath.Clean(r.Path)
		if !isRealDir(clean) {
			continue
		}
		r.Path = clean
		valid = append(valid, r)
	}
	sort.Slice(valid, func(i, j int) bool {
		if len(valid[i].Path) != len(valid[j].Path) {
			return len(valid[i].Path) < len(valid[j].Path)
		}
		return valid[i].Path < valid[j].Path
	})

	var out []types.RootInfo
	for _, r := range valid {
		covered := false
		for _, kept := range out {
			if r.Path == kept.Path {
				covered = true
				break
			}
			// Only subsume if ancestor is not transient_tmp (transient_tmp scans depth 1 only).
			if kept.Kind != "transient_tmp" && isSubpath(kept.Path, r.Path) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, r)
		}
	}
	return out
}

func isSubpath(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}
