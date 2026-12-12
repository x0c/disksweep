package rules

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"disksweep/internal/config"
	"disksweep/internal/types"
)

//go:embed builtin_rules.json
var builtinRulesBytes []byte

const cacheDirSignature = "Signature: 8a477f597d28d172789f06886806bc55"

type RuleFile struct {
	Version int    `json:"version"`
	Rules   []Rule `json:"rules"`
}

type Rule struct {
	ID                      string     `json:"id"`
	Name                    string     `json:"name"`
	Ecosystem               string     `json:"ecosystem"`
	Tier                    types.Tier `json:"tier"`
	Priority                int        `json:"priority"`
	Enabled                 *bool      `json:"enabled,omitempty"`
	RootKinds               []string   `json:"root_kinds,omitempty"`
	DirNames                []string   `json:"dir_names,omitempty"`
	DirNamesAlso            []string   `json:"dir_names_also,omitempty"`
	DirPrefixes             []string   `json:"dir_prefixes,omitempty"`
	DirSuffixes             []string   `json:"dir_suffixes,omitempty"`
	DirSuffixesAlso         []string   `json:"dir_suffixes_also,omitempty"`
	ParentMarkers           []string   `json:"parent_markers,omitempty"`
	InteriorAny             []string   `json:"interior_any,omitempty"`
	InteriorAnyFallback     []string   `json:"interior_any_fallback,omitempty"`
	InteriorAll             []string   `json:"interior_all,omitempty"`
	ForbidSourceExts        []string   `json:"forbid_source_exts,omitempty"`
	VerifyCacheDirSignature bool       `json:"verify_cachedir_signature,omitempty"`
	MinSizeBytes            int64      `json:"min_size_bytes,omitempty"`
	Description             string     `json:"description,omitempty"`
	Source                  string     `json:"source,omitempty"` // builtin | user
}

func (r Rule) IsEnabled() bool {
	return r.Enabled == nil || *r.Enabled
}

type Engine struct {
	rules []Rule
}

type MatchResult struct {
	Matched     bool   `json:"matched"`
	Rule        Rule   `json:"rule"`
	ProjectRoot string `json:"project_root,omitempty"`
	Evidence    string `json:"evidence"`
}

type ExplainStep struct {
	RuleID   string `json:"rule_id"`
	Priority int    `json:"priority"`
	Matched  bool   `json:"matched"`
	Reason   string `json:"reason"`
}

func LoadEngine(customRulesDir string, extraRuleFiles []string, disabledIDs []string) (*Engine, error) {
	base, err := ParseRuleBytes(builtinRulesBytes, "builtin")
	if err != nil {
		return nil, fmt.Errorf("load embedded builtin rules: %w", err)
	}
	byID := make(map[string]Rule, len(base))
	for _, r := range base {
		byID[r.ID] = r
	}

	var filesToLoad []string
	if customRulesDir != "" {
		if entries, err := os.ReadDir(customRulesDir); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				ext := strings.ToLower(filepath.Ext(e.Name()))
				if ext == ".json" || ext == ".jsonc" {
					filesToLoad = append(filesToLoad, filepath.Join(customRulesDir, e.Name()))
				}
			}
		}
	}
	filesToLoad = append(filesToLoad, extraRuleFiles...)

	for _, fpath := range filesToLoad {
		raw, err := os.ReadFile(fpath)
		if err != nil {
			return nil, fmt.Errorf("read rule file %s: %w", fpath, err)
		}
		custom, err := ParseRuleBytes(raw, fpath)
		if err != nil {
			return nil, fmt.Errorf("validate rule file %s: %w", fpath, err)
		}
		for _, r := range custom {
			byID[r.ID] = r
		}
	}

	disabled := make(map[string]bool, len(disabledIDs))
	for _, id := range disabledIDs {
		disabled[strings.TrimSpace(id)] = true
	}

	active := make([]Rule, 0, len(byID))
	for _, r := range byID {
		if disabled[r.ID] || !r.IsEnabled() {
			continue
		}
		active = append(active, r)
	}
	sort.Slice(active, func(i, j int) bool {
		if active[i].Priority != active[j].Priority {
			return active[i].Priority > active[j].Priority
		}
		return active[i].ID < active[j].ID
	})
	return &Engine{rules: active}, nil
}

func ParseRuleBytes(raw []byte, source string) ([]Rule, error) {
	cleaned := config.StripJSONComments(raw)
	var rf RuleFile
	dec := json.NewDecoder(bytes.NewReader(cleaned))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rf); err != nil {
		return nil, err
	}
	if len(rf.Rules) == 0 {
		return nil, fmt.Errorf("rules array cannot be empty")
	}
	seen := make(map[string]bool, len(rf.Rules))
	for i := range rf.Rules {
		r := &rf.Rules[i]
		r.ID = strings.TrimSpace(r.ID)
		if r.ID == "" {
			return nil, fmt.Errorf("rule at index %d has empty id", i)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("duplicate rule id %q in %s", r.ID, source)
		}
		seen[r.ID] = true
		if r.Name == "" {
			return nil, fmt.Errorf("rule %q missing name", r.ID)
		}
		if r.Ecosystem == "" {
			return nil, fmt.Errorf("rule %q missing ecosystem", r.ID)
		}
		switch r.Tier {
		case types.TierSafe, types.TierReinstallable, types.TierReview:
		default:
			return nil, fmt.Errorf("rule %q has invalid tier %q (must be safe, reinstallable, or review)", r.ID, r.Tier)
		}
		hasSelector := len(r.DirNames) > 0 || len(r.DirPrefixes) > 0 || len(r.DirSuffixes) > 0 ||
			len(r.InteriorAny) > 0 || len(r.InteriorAll) > 0 || len(r.DirNamesAlso) > 0 || len(r.DirSuffixesAlso) > 0
		if !hasSelector {
			return nil, fmt.Errorf("rule %q must define at least one directory name, prefix, suffix, or interior selector", r.ID)
		}
		r.Source = source
	}
	return rf.Rules, nil
}

func (e *Engine) Rules() []Rule {
	out := make([]Rule, len(e.rules))
	copy(out, e.rules)
	return out
}

// Evaluate checks dirPath against loaded rules in descending priority order.
func (e *Engine) Evaluate(dirPath string, baseName string, rootKind string, parentEntries map[string]bool) MatchResult {
	for _, r := range e.rules {
		ok, projRoot, evidence := evaluateSingleRule(r, dirPath, baseName, rootKind, parentEntries)
		if ok {
			return MatchResult{
				Matched:     true,
				Rule:        r,
				ProjectRoot: projRoot,
				Evidence:    evidence,
			}
		}
	}
	return MatchResult{}
}

func (e *Engine) Explain(dirPath string, rootKind string) (MatchResult, []ExplainStep) {
	abs, err := filepath.Abs(dirPath)
	if err == nil {
		dirPath = abs
	}
	baseName := filepath.Base(dirPath)
	parentEntries := readDirNamesSet(filepath.Dir(dirPath))
	steps := make([]ExplainStep, 0, len(e.rules))
	var winner MatchResult
	for _, r := range e.rules {
		ok, projRoot, reason := evaluateSingleRule(r, dirPath, baseName, rootKind, parentEntries)
		steps = append(steps, ExplainStep{
			RuleID:   r.ID,
			Priority: r.Priority,
			Matched:  ok,
			Reason:   reason,
		})
		if ok && !winner.Matched {
			winner = MatchResult{
				Matched:     true,
				Rule:        r,
				ProjectRoot: projRoot,
				Evidence:    reason,
			}
		}
	}
	return winner, steps
}

func evaluateSingleRule(r Rule, dirPath, baseName, rootKind string, parentEntries map[string]bool) (bool, string, string) {
	if len(r.RootKinds) > 0 && rootKind != "" {
		foundKind := false
		for _, k := range r.RootKinds {
			if k == rootKind {
				foundKind = true
				break
			}
		}
		if !foundKind {
			return false, "", fmt.Sprintf("root kind %q not in %v", rootKind, r.RootKinds)
		}
	}

	// Name / prefix / suffix matching
	hasNameConstraint := len(r.DirNames) > 0 || len(r.DirPrefixes) > 0 || len(r.DirSuffixes) > 0
	nameMatched := false
	nameReason := ""
	if hasNameConstraint {
		for _, n := range r.DirNames {
			if baseName == n {
				nameMatched = true
				nameReason = fmt.Sprintf("dir name == %q", n)
				break
			}
		}
		if !nameMatched {
			for _, p := range r.DirPrefixes {
				if strings.HasPrefix(baseName, p) {
					nameMatched = true
					nameReason = fmt.Sprintf("dir prefix %q", p)
					break
				}
			}
		}
		if !nameMatched {
			for _, s := range r.DirSuffixes {
				if strings.HasSuffix(baseName, s) {
					nameMatched = true
					nameReason = fmt.Sprintf("dir suffix %q", s)
					break
				}
			}
		}
		if !nameMatched {
			return false, "", "directory name did not match"
		}
	}

	// Special combined selector for Xcode global DerivedData entries
	altMatched := false
	for _, n := range r.DirNamesAlso {
		if baseName == n {
			altMatched = true
			nameReason = fmt.Sprintf("dir name == %q", n)
			break
		}
	}
	if !altMatched {
		for _, s := range r.DirSuffixesAlso {
			if strings.HasSuffix(baseName, s) {
				altMatched = true
				nameReason = fmt.Sprintf("dir suffix %q", s)
				break
			}
		}
	}

	// Parent project markers (check immediate parent, then grandparent for multi-module repos)
	projRoot := ""
	markerEvidence := ""
	if len(r.ParentMarkers) > 0 {
		parentDir := filepath.Dir(dirPath)
		if m := matchParentMarkers(r.ParentMarkers, parentDir, parentEntries); m != "" {
			projRoot = parentDir
			markerEvidence = fmt.Sprintf("parent has %s", m)
		} else {
			grandParent := filepath.Dir(parentDir)
			if grandParent != parentDir {
				gpEntries := readDirNamesSet(grandParent)
				if m2 := matchParentMarkers(r.ParentMarkers, grandParent, gpEntries); m2 != "" {
					projRoot = grandParent
					markerEvidence = fmt.Sprintf("grandparent has %s", m2)
				}
			}
		}
		if markerEvidence == "" && len(r.InteriorAnyFallback) > 0 {
			if im := matchInteriorAny(dirPath, r.InteriorAnyFallback); im != "" {
				projRoot = parentDir
				markerEvidence = fmt.Sprintf("interior fallback %s", im)
			}
		}
		if markerEvidence == "" {
			return false, "", fmt.Sprintf("missing parent markers %v", r.ParentMarkers)
		}
	}

	// Interior required markers
	if len(r.InteriorAny) > 0 && !altMatched {
		im := matchInteriorAny(dirPath, r.InteriorAny)
		if im == "" {
			return false, "", fmt.Sprintf("missing any interior marker %v", r.InteriorAny)
		}
		if markerEvidence == "" {
			markerEvidence = fmt.Sprintf("interior has %s", im)
		} else {
			markerEvidence += fmt.Sprintf(" + interior %s", im)
		}
	}

	if len(r.InteriorAll) > 0 {
		for _, rel := range r.InteriorAll {
			if !pathExistsNoFollow(filepath.Join(dirPath, filepath.FromSlash(rel))) {
				return false, "", fmt.Sprintf("missing required interior file %q", rel)
			}
		}
		if markerEvidence == "" {
			markerEvidence = fmt.Sprintf("interior has all %v", r.InteriorAll)
		}
	}

	if r.VerifyCacheDirSignature {
		tagFile := filepath.Join(dirPath, "CACHEDIR.TAG")
		f, err := os.Open(tagFile)
		if err != nil {
			return false, "", "cannot read CACHEDIR.TAG"
		}
		buf := make([]byte, len(cacheDirSignature)+16)
		n, _ := f.Read(buf)
		_ = f.Close()
		if !strings.HasPrefix(string(buf[:n]), cacheDirSignature) {
			return false, "", "CACHEDIR.TAG header does not match official signature"
		}
	}

	// Guard against misclassifying authored source folders (e.g. a Go package named "build/" containing .go files)
	if len(r.ForbidSourceExts) > 0 {
		if ext := hasDirectSourceFile(dirPath, r.ForbidSourceExts); ext != "" {
			return false, "", fmt.Sprintf("contains direct authored source file (%s)", ext)
		}
	}

	evidenceParts := make([]string, 0, 2)
	if nameReason != "" {
		evidenceParts = append(evidenceParts, nameReason)
	}
	if markerEvidence != "" {
		evidenceParts = append(evidenceParts, markerEvidence)
	}
	return true, projRoot, strings.Join(evidenceParts, "; ")
}

func matchParentMarkers(patterns []string, dir string, entries map[string]bool) string {
	for _, pat := range patterns {
		if !strings.ContainsAny(pat, "*?[") {
			if entries != nil {
				if entries[pat] {
					return pat
				}
			} else if pathExistsNoFollow(filepath.Join(dir, pat)) {
				return pat
			}
			continue
		}
		if entries != nil {
			for name := range entries {
				if ok, _ := filepath.Match(pat, name); ok {
					return name
				}
			}
		} else if matches, _ := filepath.Glob(filepath.Join(dir, pat)); len(matches) > 0 {
			return filepath.Base(matches[0])
		}
	}
	return ""
}

func matchInteriorAny(dirPath string, relPaths []string) string {
	for _, rel := range relPaths {
		if pathExistsNoFollow(filepath.Join(dirPath, filepath.FromSlash(rel))) {
			return rel
		}
	}
	return ""
}

func pathExistsNoFollow(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func readDirNamesSet(dir string) map[string]bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	set := make(map[string]bool, len(entries))
	for _, e := range entries {
		set[e.Name()] = true
	}
	return set
}

func hasDirectSourceFile(dirPath string, exts []string) string {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return ""
	}
	extSet := make(map[string]bool, len(exts))
	for _, e := range exts {
		extSet[strings.ToLower(e)] = true
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if strings.HasSuffix(strings.ToLower(entry.Name()), ".d.ts") {
			continue
		}
		if extSet[ext] {
			return entry.Name()
		}
	}
	return ""
}

func CustomRuleTemplate() string {
	return `{
  // Custom rules for disksweep. Save in ~/.config/disksweep/rules.d/my-rules.jsonc
  "version": 1,
  "rules": [
    {
      "id": "unity-library-cache",
      "name": "Unity Engine Library & Temp Cache",
      "ecosystem": "unity",
      "tier": "safe",
      "priority": 90,
      "dir_names": ["Library", "Temp", "Obj"],
      "parent_markers": ["Assembly-CSharp.csproj", "ProjectSettings"],
      "description": "Unity local imported asset database and temporary build cache."
    }
  ]
}
`
}
