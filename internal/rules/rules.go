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

	"github.com/x0c/disksweep/internal/config"
	"github.com/x0c/disksweep/internal/types"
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
	TargetKind              string     `json:"target_kind,omitempty"` // "" / "dir" | "file"
	Enabled                 *bool      `json:"enabled,omitempty"`
	RootKinds               []string   `json:"root_kinds,omitempty"`
	DirNames                []string   `json:"dir_names,omitempty"`
	DirNamesAlso            []string   `json:"dir_names_also,omitempty"`
	DirPrefixes             []string   `json:"dir_prefixes,omitempty"`
	DirSuffixes             []string   `json:"dir_suffixes,omitempty"`
	DirSuffixesAlso         []string   `json:"dir_suffixes_also,omitempty"`
	FileSuffixes            []string   `json:"file_suffixes,omitempty"`
	ParentDirNames          []string   `json:"parent_dir_names,omitempty"`
	ParentMarkers           []string   `json:"parent_markers,omitempty"`
	InteriorAny             []string   `json:"interior_any,omitempty"`
	InteriorGlobsAlso       []string   `json:"interior_globs_also,omitempty"`
	InteriorAnyFallback     []string   `json:"interior_any_fallback,omitempty"`
	InteriorAll             []string   `json:"interior_all,omitempty"`
	ForbidSourceExts        []string   `json:"forbid_source_exts,omitempty"`
	VerifyCacheDirSignature bool       `json:"verify_cachedir_signature,omitempty"`
	VerifyXcodeDerivedPlist bool       `json:"verify_xcode_derived_plist,omitempty"`
	VerifyExecutableMagic   bool       `json:"verify_executable_magic,omitempty"`
	MinSizeBytes            int64      `json:"min_size_bytes,omitempty"`
	Description             string     `json:"description,omitempty"`
	Source                  string     `json:"source,omitempty"`
}

func (r Rule) IsEnabled() bool {
	return r.Enabled == nil || *r.Enabled
}

func (r Rule) IsFileRule() bool {
	return r.TargetKind == "file"
}

type Engine struct {
	dirRules  []Rule
	fileRules []Rule
	allRules  []Rule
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

	all := make([]Rule, 0, len(byID))
	for _, r := range byID {
		if disabled[r.ID] || !r.IsEnabled() {
			continue
		}
		all = append(all, r)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Priority != all[j].Priority {
			return all[i].Priority > all[j].Priority
		}
		return all[i].ID < all[j].ID
	})

	var dRules, fRules []Rule
	for _, r := range all {
		if r.IsFileRule() {
			fRules = append(fRules, r)
		} else {
			dRules = append(dRules, r)
		}
	}
	return &Engine{dirRules: dRules, fileRules: fRules, allRules: all}, nil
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
		if r.Name == "" || r.Ecosystem == "" {
			return nil, fmt.Errorf("rule %q missing name or ecosystem", r.ID)
		}
		switch r.Tier {
		case types.TierSafe, types.TierReinstallable, types.TierReview:
		default:
			return nil, fmt.Errorf("rule %q has invalid tier %q", r.ID, r.Tier)
		}
		hasSelector := len(r.DirNames) > 0 || len(r.DirPrefixes) > 0 || len(r.DirSuffixes) > 0 ||
			len(r.FileSuffixes) > 0 || len(r.InteriorAny) > 0 || len(r.InteriorAll) > 0 ||
			len(r.DirNamesAlso) > 0 || len(r.DirSuffixesAlso) > 0 || r.VerifyXcodeDerivedPlist
		if !hasSelector {
			return nil, fmt.Errorf("rule %q must define at least one selector", r.ID)
		}
		r.Source = source
	}
	return rf.Rules, nil
}

func (e *Engine) Rules() []Rule {
	out := make([]Rule, len(e.allRules))
	copy(out, e.allRules)
	return out
}

func (e *Engine) HasFileRules() bool {
	return len(e.fileRules) > 0
}

func (e *Engine) EvaluateDir(dirPath, baseName, rootKind string, parentEntries map[string]bool) MatchResult {
	for _, r := range e.dirRules {
		if ok, projRoot, evidence := evaluateDirRule(r, dirPath, baseName, rootKind, parentEntries); ok {
			return MatchResult{Matched: true, Rule: r, ProjectRoot: projRoot, Evidence: evidence}
		}
	}
	return MatchResult{}
}

func (e *Engine) EvaluateFile(filePath, baseName string, sizeBytes int64, parentEntries map[string]bool) MatchResult {
	for _, r := range e.fileRules {
		if ok, projRoot, evidence := evaluateFileRule(r, filePath, baseName, sizeBytes, parentEntries); ok {
			return MatchResult{Matched: true, Rule: r, ProjectRoot: projRoot, Evidence: evidence}
		}
	}
	return MatchResult{}
}

func (e *Engine) Explain(targetPath string, rootKind string) (MatchResult, []ExplainStep) {
	abs, err := filepath.Abs(targetPath)
	if err == nil {
		targetPath = abs
	}
	baseName := filepath.Base(targetPath)
	parentEntries := readDirNamesSet(filepath.Dir(targetPath))
	info, statErr := os.Lstat(targetPath)
	isFile := statErr == nil && !info.IsDir()

	var steps []ExplainStep
	var winner MatchResult
	for _, r := range e.allRules {
		var ok bool
		var projRoot, reason string
		if isFile {
			if !r.IsFileRule() {
				continue
			}
			ok, projRoot, reason = evaluateFileRule(r, targetPath, baseName, info.Size(), parentEntries)
		} else {
			if r.IsFileRule() {
				continue
			}
			ok, projRoot, reason = evaluateDirRule(r, targetPath, baseName, rootKind, parentEntries)
		}
		steps = append(steps, ExplainStep{RuleID: r.ID, Priority: r.Priority, Matched: ok, Reason: reason})
		if ok && !winner.Matched {
			winner = MatchResult{Matched: true, Rule: r, ProjectRoot: projRoot, Evidence: reason}
		}
	}
	return winner, steps
}

func evaluateFileRule(r Rule, filePath, baseName string, sizeBytes int64, parentEntries map[string]bool) (bool, string, string) {
	if r.MinSizeBytes > 0 && sizeBytes < r.MinSizeBytes {
		return false, "", fmt.Sprintf("file size %d < min_size_bytes %d", sizeBytes, r.MinSizeBytes)
	}
	suffixMatched := ""
	for _, s := range r.FileSuffixes {
		if strings.HasSuffix(baseName, s) {
			suffixMatched = s
			break
		}
	}
	if suffixMatched == "" {
		return false, "", "file suffix did not match"
	}
	projRoot := ""
	markerEv := ""
	if len(r.ParentMarkers) > 0 {
		parentDir := filepath.Dir(filePath)
		if m := matchParentMarkers(r.ParentMarkers, parentDir, parentEntries); m != "" {
			projRoot = parentDir
			markerEv = "parent has " + m
		} else {
			return false, "", fmt.Sprintf("missing parent markers %v", r.ParentMarkers)
		}
	}
	if r.VerifyExecutableMagic {
		ok, fmtName := hasExecutableBinaryMagic(filePath)
		if !ok {
			return false, "", "file header is not a compiled Mach-O/ELF/PE executable"
		}
		if markerEv != "" {
			markerEv += "; " + fmtName
		} else {
			markerEv = fmtName
		}
	}
	return true, projRoot, fmt.Sprintf("file suffix %q; %s", suffixMatched, markerEv)
}

func evaluateDirRule(r Rule, dirPath, baseName, rootKind string, parentEntries map[string]bool) (bool, string, string) {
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

	if len(r.ParentDirNames) > 0 {
		pName := filepath.Base(filepath.Dir(dirPath))
		matchedParentName := false
		for _, pn := range r.ParentDirNames {
			if pName == pn {
				matchedParentName = true
				break
			}
		}
		if !matchedParentName {
			return false, "", fmt.Sprintf("parent dir %q not in %v", pName, r.ParentDirNames)
		}
	}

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

	if r.VerifyXcodeDerivedPlist {
		if !hasXcodeDerivedDataPlist(dirPath) {
			return false, "", "no Xcode DerivedData info.plist (<key>WorkspacePath</key>) + Build/"
		}
		nameReason = "Xcode DerivedData info.plist WorkspacePath + Build/"
	}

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

	if len(r.InteriorAny) > 0 && !altMatched {
		im := matchInteriorAny(dirPath, r.InteriorAny)
		if im == "" && len(r.InteriorGlobsAlso) > 0 {
			im = matchInteriorGlobs(dirPath, r.InteriorGlobsAlso)
		}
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

	if len(r.ForbidSourceExts) > 0 {
		if ext := hasDirectSourceFile(dirPath, r.ForbidSourceExts); ext != "" {
			return false, "", fmt.Sprintf("contains direct authored source file (%s)", ext)
		}
	}

	var evidenceParts []string
	if nameReason != "" {
		evidenceParts = append(evidenceParts, nameReason)
	}
	if markerEvidence != "" {
		evidenceParts = append(evidenceParts, markerEvidence)
	}
	return true, projRoot, strings.Join(evidenceParts, "; ")
}

func hasXcodeDerivedDataPlist(dirPath string) bool {
	if !pathExistsNoFollow(filepath.Join(dirPath, "Build")) &&
		!pathExistsNoFollow(filepath.Join(dirPath, "ModuleCache.noindex")) {
		return false
	}
	plistPath := filepath.Join(dirPath, "info.plist")
	f, err := os.Open(plistPath)
	if err != nil {
		return false
	}
	buf := make([]byte, 2048)
	n, _ := f.Read(buf)
	_ = f.Close()
	if n == 0 {
		return false
	}
	// Xcode DerivedData info.plist always contains WorkspacePath (or binary plist "WorkspacePath").
	return bytes.Contains(buf[:n], []byte("WorkspacePath"))
}

func hasExecutableBinaryMagic(filePath string) (bool, string) {
	f, err := os.Open(filePath)
	if err != nil {
		return false, ""
	}
	var hdr [4]byte
	n, _ := f.Read(hdr[:])
	_ = f.Close()
	if n < 4 {
		return false, ""
	}
	switch {
	case hdr == [4]byte{0xCF, 0xFA, 0xED, 0xFE} || hdr == [4]byte{0xFE, 0xED, 0xFA, 0xCF} ||
		hdr == [4]byte{0xCE, 0xFA, 0xED, 0xFE} || hdr == [4]byte{0xCA, 0xFE, 0xBA, 0xBE}:
		return true, "Mach-O binary"
	case hdr == [4]byte{0x7F, 'E', 'L', 'F'}:
		return true, "ELF binary"
	case hdr[0] == 'M' && hdr[1] == 'Z':
		return true, "PE executable"
	default:
		return false, ""
	}
}

func matchInteriorGlobs(dirPath string, globs []string) string {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return ""
	}
	for _, pat := range globs {
		for _, e := range entries {
			if ok, _ := filepath.Match(pat, e.Name()); ok {
				return e.Name()
			}
		}
	}
	return ""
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
		low := strings.ToLower(entry.Name())
		if strings.HasSuffix(low, ".d.ts") {
			continue
		}
		ext := strings.ToLower(filepath.Ext(low))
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
