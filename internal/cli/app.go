package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/x0c/disksweep/internal/cleaner"
	"github.com/x0c/disksweep/internal/config"
	"github.com/x0c/disksweep/internal/discovery"
	"github.com/x0c/disksweep/internal/platform"
	"github.com/x0c/disksweep/internal/rules"
	"github.com/x0c/disksweep/internal/scanner"
	"github.com/x0c/disksweep/internal/types"
)

type globalFlags struct {
	jsonMode   bool
	prettyJSON bool
	noColor    bool
	noInput    bool
}

func Run(args []string, version, commit string) int {
	gf, rest := extractGlobalFlags(args)
	ic := DetectIO(gf.jsonMode, gf.prettyJSON, gf.noColor, gf.noInput, version, commit)

	if len(rest) == 0 {
		printRootUsage(ic.Stdout)
		return types.ExitSuccess
	}

	sub := rest[0]
	subArgs := rest[1:]

	switch sub {
	case "help", "-h", "--help":
		printRootUsage(ic.Stdout)
		return types.ExitSuccess
	case "version", "--version", "-v":
		return runVersion(ic, subArgs)
	case "describe":
		return runDescribe(ic, subArgs)
	case "scan", "check":
		return runScanOrPlan(ic, subArgs, false)
	case "plan":
		return runScanOrPlan(ic, subArgs, true)
	case "clean":
		return runClean(ic, subArgs)
	case "restore":
		return runRestore(ic, subArgs)
	case "staging":
		return runStaging(ic, subArgs)
	case "rules":
		return runRules(ic, subArgs)
	case "audit":
		return runAudit(ic, subArgs)
	case "doctor":
		return runDoctor(ic, subArgs)
	case "schema":
		return runSchema(ic, subArgs)
	default:
		catalog := CommandCatalog()
		names := make([]string, 0, len(catalog))
		for _, c := range catalog {
			names = append(names, c.Name)
		}
		sim := SuggestSimilar(sub, names)
		ctx := map[string]any{"available_commands": names}
		next := []string{ic.BinPath + " --help"}
		hint := "Use one of the supported subcommands."
		if len(sim) > 0 {
			ctx["similar_commands"] = sim
			hint = fmt.Sprintf("Did you mean %q?", sim[0])
			next = append([]string{ic.BinPath + " " + sim[0] + " --help"}, next...)
		}
		return ic.WriteError(types.ErrInvalidArgument, false, fmt.Sprintf("unknown command %q", sub), hint, ctx, next)
	}
}

func extractGlobalFlags(args []string) (globalFlags, []string) {
	var gf globalFlags
	out := make([]string, 0, len(args))
	for _, a := range args {
		switch a {
		case "--json":
			gf.jsonMode = true
		case "--pretty":
			gf.prettyJSON = true
		case "--no-color":
			gf.noColor = true
		case "--no-input", "--non-interactive":
			gf.noInput = true
		default:
			out = append(out, a)
		}
	}
	return gf, out
}

func reorderFlagsFirst(args []string, boolFlags map[string]bool) []string {
	var flagsPart []string
	var posPart []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posPart = append(posPart, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagsPart = append(flagsPart, a)
			if !strings.Contains(a, "=") && !boolFlags[a] && i+1 < len(args) {
				flagsPart = append(flagsPart, args[i+1])
				i++
			}
			continue
		}
		posPart = append(posPart, a)
	}
	return append(flagsPart, posPart...)
}

func printRootUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `disksweep — Fast, context-aware, reversible developer disk & build-cache cleaner

Usage:
  disksweep <command> [flags]

Core Commands:
  scan        [read]        Autonomously discover workspaces & caches, classify artifacts, and measure space (alias: check)
  plan        [write_local] Generate and save a fingerprinted cleanup plan for read-before-write execution
  clean       [write_local] Reclaim build caches safely via reversible staging (default), OS Trash, or permanent delete
  restore     [write_local] Atomically restore a staged cleanup run back to its original paths
  staging     [write_local] List or permanently purge confirmed staging runs

Extensibility & Governance:
  rules       [read]        List loaded rules, explain why a path matched, validate custom rules, or print a template
  audit       [read]        Inspect or cryptographically verify the SHA-256 hash-chained cleanup ledger
  doctor      [read]        Verify configuration, rule engine, disk health, and active build processes
  describe    [read]        Print machine-readable command, flag, risk, and exit-code contract metadata
  schema      [read]        Print JSON Schema for custom rule files (~/.config/disksweep/rules.d/*.jsonc)
  version     [read]        Print version and build commit

Global Flags:
  --json       Emit structured {ok, data, error, meta} JSON output (auto-enabled on non-TTY stdout)
  --pretty     Pretty-print JSON output
  --no-color   Disable ANSI colors (also honors NO_COLOR=1)
  --no-input   Disable interactive prompts

Examples:
  disksweep scan
  disksweep scan --summary --json
  disksweep scan --roots ~/Projects --min-age 7d --include-deps
  disksweep plan --min-age 72h
  disksweep clean --plan <plan_id> --mode stage
  disksweep restore <run_id>
  disksweep rules explain ./my-app/target`)
}

func rejectExtraPositionals(ic IOContext, cmdName string, args []string) (bool, int) {
	if len(args) == 0 {
		return false, 0
	}
	if args[0] == "-h" || args[0] == "--help" {
		_, _ = fmt.Fprintf(ic.Stdout, "Usage: disksweep %s [--json]\n", cmdName)
		return true, types.ExitSuccess
	}
	return true, ic.WriteError(
		types.ErrInvalidArgument,
		false,
		fmt.Sprintf("%s accepts no positional arguments (got %v)", cmdName, args),
		"Remove unexpected arguments or check command usage.",
		nil,
		[]string{ic.BinPath + " " + cmdName},
	)
}

func runVersion(ic IOContext, args []string) int {
	if handled, code := rejectExtraPositionals(ic, "version", args); handled {
		return code
	}
	payload := map[string]any{
		"name":       "disksweep",
		"version":    ic.Version,
		"commit":     ic.Commit,
		"go_version": runtime.Version(),
		"os":         runtime.GOOS,
		"arch":       runtime.GOARCH,
	}
	if ic.JSONMode {
		return ic.WriteSuccess(payload, false)
	}
	_, _ = fmt.Fprintf(ic.Stdout, "disksweep %s (commit %s, %s/%s, %s)\n",
		ic.Version, ic.Commit, runtime.GOOS, runtime.GOARCH, runtime.Version())
	return types.ExitSuccess
}

func runDescribe(ic IOContext, args []string) int {
	catalog := CommandCatalog()
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help") {
		_, _ = fmt.Fprintln(ic.Stdout, "Usage: disksweep describe [command] [--json]")
		return types.ExitSuccess
	}
	if len(args) > 1 {
		return ic.WriteError(types.ErrInvalidArgument, false, "describe accepts at most one command name", "", nil, []string{ic.BinPath + " describe --json"})
	}
	exitCodes := map[string]int{
		"success":        types.ExitSuccess,
		"general_error":  types.ExitGeneral,
		"invalid_usage":  types.ExitUsage,
		"not_found":      types.ExitNotFound,
		"safety_blocked": types.ExitSafetyBlocked,
		"conflict":       types.ExitConflict,
		"partial":        types.ExitPartial,
	}
	if len(args) == 1 {
		target := strings.ToLower(strings.TrimSpace(args[0]))
		names := make([]string, 0, len(catalog))
		for _, spec := range catalog {
			names = append(names, spec.Name)
			if spec.Name == target {
				if ic.JSONMode {
					return ic.WriteSuccess(map[string]any{"command": spec, "exit_codes": exitCodes}, false)
				}
				_, _ = fmt.Fprintf(ic.Stdout, "%s [%s] — %s\n", spec.Name, spec.Risk, spec.Summary)
				return types.ExitSuccess
			}
			for _, al := range spec.Aliases {
				if al == target {
					if ic.JSONMode {
						return ic.WriteSuccess(map[string]any{"command": spec, "exit_codes": exitCodes}, false)
					}
					_, _ = fmt.Fprintf(ic.Stdout, "%s [%s] — %s\n", spec.Name, spec.Risk, spec.Summary)
					return types.ExitSuccess
				}
			}
		}
		sim := SuggestSimilar(target, names)
		return ic.WriteError(
			types.ErrNotFound,
			false,
			fmt.Sprintf("unknown command %q", target),
			"Run 'disksweep describe' to inspect all commands.",
			map[string]any{"available_commands": names, "similar_commands": sim},
			[]string{ic.BinPath + " describe --json"},
		)
	}

	payload := map[string]any{
		"name":       "disksweep",
		"version":    ic.Version,
		"exit_codes": exitCodes,
		"commands":   catalog,
	}
	if ic.JSONMode {
		return ic.WriteSuccess(payload, false)
	}
	rows := make([][]string, 0, len(catalog))
	for _, c := range catalog {
		rows = append(rows, []string{c.Name, c.Risk, c.Summary})
	}
	RenderTable(ic.Stdout, []string{"COMMAND", "RISK", "SUMMARY"}, rows)
	return types.ExitSuccess
}

func runScanOrPlan(ic IOContext, args []string, forceSavePlan bool) int {
	cmdName := "scan"
	if forceSavePlan {
		cmdName = "plan"
	}
	fs := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var rootsFlag string
	var minAgeRaw string
	var minSizeRaw string
	var includeDeps bool
	var noSysCaches bool
	var ecosystem string
	var statusFilter string
	var limit int
	var summaryOnly bool
	var verbose bool
	var workers int
	var maxDepth int
	var ruleFile string
	var savePlan bool
	var outFile string
	var forceOut bool
	var showHelp bool

	fs.StringVar(&rootsFlag, "roots", "", "Comma-separated root directories to scan")
	fs.StringVar(&rootsFlag, "root", "", "Alias for --roots")
	fs.StringVar(&rootsFlag, "path", "", "Alias for --roots")
	fs.StringVar(&minAgeRaw, "min-age", "", "Minimum quiet age before marking reclaimable (e.g. 72h, 7d, 0)")
	fs.StringVar(&minAgeRaw, "age", "", "Alias for --min-age")
	fs.StringVar(&minAgeRaw, "older-than", "", "Alias for --min-age")
	fs.StringVar(&minSizeRaw, "min-size", "1MB", "Minimum allocated size to report (e.g. 0, 512KB, 10MB)")
	fs.BoolVar(&includeDeps, "include-deps", false, "Include reinstallable dependency/package caches")
	fs.BoolVar(&noSysCaches, "no-system-caches", false, "Skip OS/toolchain cache roots")
	fs.StringVar(&ecosystem, "ecosystem", "", "Filter by ecosystem")
	fs.StringVar(&statusFilter, "status", "", "Filter by status (reclaimable, active_recent, opt_in_deps, blocked)")
	fs.IntVar(&limit, "limit", 50, "Maximum candidates returned (0 = unlimited)")
	fs.IntVar(&limit, "top", 50, "Alias for --limit")
	fs.IntVar(&limit, "n", 50, "Alias for --limit")
	fs.BoolVar(&summaryOnly, "summary", false, "Return summary & ecosystem totals only (omit candidates list)")
	fs.BoolVar(&verbose, "verbose", false, "Include rule_name, apparent_bytes, and match evidence")
	fs.IntVar(&workers, "workers", 0, "Concurrent scanner worker count (0 = auto)")
	fs.IntVar(&maxDepth, "max-depth", 6, "Maximum workspace recursion depth")
	fs.StringVar(&ruleFile, "rules", "", "Additional custom rule JSON/JSONC file")
	fs.BoolVar(&savePlan, "save-plan", false, "Persist fingerprinted plan")
	fs.StringVar(&outFile, "out", "", "Write full JSON report atomically to file")
	fs.BoolVar(&forceOut, "force", false, "Allow --out to overwrite an existing regular file")
	fs.BoolVar(&showHelp, "help", false, "Show help")
	fs.BoolVar(&showHelp, "h", false, "Show help")

	boolSet := map[string]bool{
		"--include-deps": true, "--no-system-caches": true, "--save-plan": true,
		"--summary": true, "--verbose": true, "--force": true, "--help": true, "-h": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolSet)); err != nil {
		return ic.WriteError(
			types.ErrInvalidArgument,
			false,
			err.Error(),
			fmt.Sprintf("Inspect valid flags with '%s describe %s --json'.", ic.BinPath, cmdName),
			nil,
			[]string{fmt.Sprintf("%s describe %s --json", ic.BinPath, cmdName)},
		)
	}
	if showHelp {
		_, _ = fmt.Fprintf(ic.Stdout, "[risk: %s] Usage: disksweep %s [--roots PATHS] [--min-age 72h] [--min-size 1MB] [--include-deps] [--summary] [--limit 50]\n",
			map[bool]string{false: "read", true: "write_local"}[forceSavePlan], cmdName)
		return types.ExitSuccess
	}

	paths, err := config.ResolvePaths()
	if err != nil {
		return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
	}
	cfg, err := config.LoadUserConfig(paths)
	if err != nil {
		return ic.WriteError(types.ErrInvalidArgument, false, err.Error(), "Fix syntax in "+paths.ConfigFile, nil, nil)
	}

	if minAgeRaw == "" {
		if cfg.DefaultMinAge != "" {
			minAgeRaw = cfg.DefaultMinAge
		} else {
			minAgeRaw = "72h"
		}
	}
	minAge, err := types.ParseDurationHuman(minAgeRaw)
	if err != nil {
		return ic.WriteError(types.ErrInvalidArgument, false, fmt.Sprintf("invalid --min-age %q: %v", minAgeRaw, err), "Examples: 0, 6h, 72h, 7d, 14d", nil, nil)
	}
	minBytes, err := parseByteSize(minSizeRaw)
	if err != nil {
		return ic.WriteError(types.ErrInvalidArgument, false, fmt.Sprintf("invalid --min-size %q: %v", minSizeRaw, err), "Examples: 0, 512KB, 1MB, 100MB", nil, nil)
	}

	var extraRules []string
	if ruleFile != "" {
		extraRules = append(extraRules, config.ExpandHome(ruleFile))
	}
	eng, err := rules.LoadEngine(paths.RulesDir, extraRules, cfg.DisabledRules)
	if err != nil {
		return ic.WriteError(types.ErrRuleValidation, false, err.Error(), "", nil, []string{ic.BinPath + " rules list"})
	}

	incSys := !noSysCaches
	if cfg.IncludeSystemCaches != nil && !noSysCaches {
		incSys = *cfg.IncludeSystemCaches
	}
	var explicitRoots []string
	if rootsFlag != "" {
		explicitRoots = append(explicitRoots, rootsFlag)
	}
	explicitRoots = append(explicitRoots, fs.Args()...)

	roots := discovery.DiscoverRoots(explicitRoots, cfg, incSys)
	needFullList := forceSavePlan || savePlan || outFile != ""
	scanLimit := limit
	scanSummaryOnly := summaryOnly
	if needFullList {
		scanLimit = 0
		scanSummaryOnly = false
	}
	if workers <= 0 && cfg.Workers > 0 {
		workers = cfg.Workers
	}

	rep, err := scanner.Run(scanner.Options{
		Roots:        roots,
		Engine:       eng,
		UserConfig:   cfg,
		MinAge:       minAge,
		MinSizeBytes: minBytes,
		IncludeDeps:  includeDeps,
		Ecosystem:    ecosystem,
		StatusFilter: statusFilter,
		Limit:        scanLimit,
		SummaryOnly:  scanSummaryOnly,
		Verbose:      verbose,
		Workers:      workers,
		MaxWalkDepth: maxDepth,
	})
	if err != nil {
		return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
	}

	if outFile != "" {
		rawOut, _ := json.MarshalIndent(rep, "", "  ")
		writtenPath, wErr := WriteAtomicOutput(config.ExpandHome(outFile), rawOut, forceOut)
		if wErr != nil {
			code := types.ErrInternal
			if errors.Is(wErr, ErrOutputExists) {
				code = types.ErrOutputExists
			}
			return ic.WriteError(code, false, wErr.Error(), "", nil, nil)
		}
		rep.OutFile = writtenPath
	}

	var planPath string
	if forceSavePlan || savePlan {
		planRec := cleaner.BuildPlanFromReport(rep, includeDeps)
		planPath, err = cleaner.SavePlan(paths, planRec)
		if err != nil {
			return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
		}
	}

	if needFullList {
		if summaryOnly {
			rep.Summary.OmittedCandidates = len(rep.Candidates)
			rep.Summary.ReturnedCandidates = 0
			rep.Summary.Truncated = len(rep.Candidates) > 0
			rep.Candidates = nil
		} else if limit > 0 && len(rep.Candidates) > limit {
			rep.Summary.OmittedCandidates = len(rep.Candidates) - limit
			rep.Candidates = rep.Candidates[:limit]
			rep.Summary.ReturnedCandidates = limit
			rep.Summary.Truncated = true
		}
	}

	if ic.JSONMode {
		if forceSavePlan {
			return ic.WriteSuccess(map[string]any{
				"plan_id":   rep.PlanID,
				"plan_file": planPath,
				"report":    rep,
				"next_commands": []string{
					fmt.Sprintf("%s clean --plan %s --mode stage", ic.BinPath, rep.PlanID),
					fmt.Sprintf("%s clean --plan %s --mode trash", ic.BinPath, rep.PlanID),
					fmt.Sprintf("%s clean --plan %s --mode permanent", ic.BinPath, rep.PlanID),
				},
			}, rep.Coverage.PermissionErrors > 0)
		}
		return ic.WriteSuccess(rep, rep.Coverage.PermissionErrors > 0)
	}

	renderHumanScan(ic, rep, planPath)
	return types.ExitSuccess
}

func renderHumanScan(ic IOContext, rep types.ScanReport, planPath string) {
	w := ic.Stdout
	_, _ = fmt.Fprintf(w, "%s  Disk Free: %s / %s (%.1f%% used)  |  Scanned %d roots (%d dirs, %d files) in %d ms\n",
		ic.Color("1;36", "disksweep"),
		ic.Color("1;32", rep.Disk.FreeHuman),
		rep.Disk.TotalHuman,
		rep.Disk.UsedPercent,
		rep.Coverage.RootsScanned,
		rep.Coverage.DirsVisited,
		rep.Coverage.FilesMeasured,
		rep.Coverage.DurationMs,
	)
	_, _ = fmt.Fprintf(w, "Summary (min-age %s): %s (%d)  |  Recent: %s (%d)  |  Opt-in Deps: %s (%d)  |  Blocked: %s (%d)\n\n",
		rep.MinAge,
		ic.Color("1;32", "Reclaimable "+rep.Summary.ReclaimableHuman),
		rep.Summary.ReclaimableCount,
		rep.Summary.ActiveRecentHuman,
		rep.Summary.ActiveRecentCount,
		rep.Summary.OptInDepsHuman,
		rep.Summary.OptInDepsCount,
		rep.Summary.BlockedHuman,
		rep.Summary.BlockedCount,
	)

	if len(rep.Summary.ByEcosystem) > 0 {
		ecoRows := make([][]string, 0, len(rep.Summary.ByEcosystem))
		for _, es := range rep.Summary.ByEcosystem {
			ecoRows = append(ecoRows, []string{es.Ecosystem, strconv.Itoa(es.Count), es.AllocatedHuman, es.ReclaimableHuman})
		}
		RenderTable(w, []string{"ECOSYSTEM", "ITEMS", "TOTAL_SIZE", "RECLAIMABLE"}, ecoRows)
		_, _ = fmt.Fprintln(w)
	}

	if len(rep.Candidates) == 0 {
		if rep.Summary.TotalCandidates == 0 {
			_, _ = fmt.Fprintln(w, "No matching build/cache items found.")
		}
		return
	}

	rows := make([][]string, 0, len(rep.Candidates))
	home, _ := os.UserHomeDir()
	for _, c := range rep.Candidates {
		dispPath := c.Path
		if home != "" && strings.HasPrefix(dispPath, home+string(os.PathSeparator)) {
			dispPath = "~" + dispPath[len(home):]
		}
		statusCol := string(c.Status)
		switch c.Status {
		case types.StatusReclaimable:
			statusCol = ic.Color("32", "reclaimable")
		case types.StatusActive:
			statusCol = ic.Color("33", "recent")
		case types.StatusOptInDeps:
			statusCol = "opt-in-deps"
		case types.StatusBlocked:
			reason := "blocked"
			if len(c.Blocks) > 0 {
				reason = "blocked:" + c.Blocks[0].Code
			}
			statusCol = ic.Color("31", reason)
		}
		rows = append(rows, []string{
			c.AllocatedHuman,
			c.AgeHuman,
			c.Ecosystem,
			c.RuleID,
			statusCol,
			dispPath,
		})
	}
	RenderTable(w, []string{"SIZE", "QUIET_AGE", "ECOSYSTEM", "RULE", "STATUS", "PATH"}, rows)
	if rep.Summary.Truncated && rep.Summary.ReturnedCandidates > 0 {
		_, _ = fmt.Fprintf(w, "\nShowing top %d of %d items (%d omitted; pass --limit 0 to view all).\n",
			rep.Summary.ReturnedCandidates, rep.Summary.TotalCandidates, rep.Summary.OmittedCandidates)
	}
	if planPath != "" {
		_, _ = fmt.Fprintf(w, "\nSaved Plan ID: %s (%s)\n", ic.Color("1;36", rep.PlanID), planPath)
		_, _ = fmt.Fprintf(w, "  Reversible stage:  %s clean --plan %s --mode stage\n", ic.BinPath, rep.PlanID)
		_, _ = fmt.Fprintf(w, "  Move to OS Trash:  %s clean --plan %s --mode trash\n", ic.BinPath, rep.PlanID)
		_, _ = fmt.Fprintf(w, "  Permanent delete:  %s clean --plan %s --mode permanent\n", ic.BinPath, rep.PlanID)
	} else if rep.Summary.ReclaimableCount > 0 {
		_, _ = fmt.Fprintf(w, "\nNext: run '%s plan' to lock a cleanup plan, or '%s clean --dry-run' to preview.\n", ic.BinPath, ic.BinPath)
	}
}

func runClean(ic IOContext, args []string) int {
	fs := flag.NewFlagSet("clean", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var planID string
	var modeRaw string
	var dryRun bool
	var yes bool
	var rootsFlag string
	var minAgeRaw string
	var includeDeps bool
	var noSysCaches bool
	var onlyRulesRaw string
	var ruleFile string
	var showHelp bool

	fs.StringVar(&planID, "plan", "", "Execute a saved fingerprinted plan ID from 'disksweep plan'")
	fs.StringVar(&modeRaw, "mode", "", "Cleanup mode: stage (default, reversible), trash, or permanent")
	fs.BoolVar(&dryRun, "dry-run", false, "Simulate cleanup with zero filesystem modifications")
	fs.BoolVar(&yes, "yes", false, "Confirm live cleanup without interactive prompt")
	fs.StringVar(&rootsFlag, "roots", "", "Comma-separated roots when scanning live without --plan")
	fs.StringVar(&rootsFlag, "root", "", "Alias for --roots")
	fs.StringVar(&rootsFlag, "path", "", "Alias for --roots")
	fs.StringVar(&minAgeRaw, "min-age", "", "Minimum quiet age when scanning live (default: 72h)")
	fs.StringVar(&minAgeRaw, "age", "", "Alias for --min-age")
	fs.StringVar(&minAgeRaw, "older-than", "", "Alias for --min-age")
	fs.BoolVar(&includeDeps, "include-deps", false, "Include reinstallable dependency/package caches")
	fs.BoolVar(&noSysCaches, "no-system-caches", false, "Skip OS/toolchain cache roots")
	fs.StringVar(&onlyRulesRaw, "only-rules", "", "Comma-separated rule IDs to clean")
	fs.StringVar(&onlyRulesRaw, "rule", "", "Alias for --only-rules")
	fs.StringVar(&ruleFile, "rules", "", "Additional custom rule JSON/JSONC file")
	fs.BoolVar(&showHelp, "help", false, "Show help")
	fs.BoolVar(&showHelp, "h", false, "Show help")

	boolSet := map[string]bool{
		"--dry-run": true, "--yes": true, "--include-deps": true, "--no-system-caches": true, "--help": true, "-h": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolSet)); err != nil {
		return ic.WriteError(types.ErrInvalidArgument, false, err.Error(), "", nil, []string{ic.BinPath + " describe clean --json"})
	}
	if showHelp {
		_, _ = fmt.Fprintln(ic.Stdout, "[risk: write_local] Usage: disksweep clean [--plan PLAN_ID] [--mode stage|trash|permanent] [--dry-run] [--min-age 72h] [--only-rules ID1,ID2] [--yes]")
		return types.ExitSuccess
	}

	paths, err := config.ResolvePaths()
	if err != nil {
		return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
	}
	cfg, err := config.LoadUserConfig(paths)
	if err != nil {
		return ic.WriteError(types.ErrInvalidArgument, false, err.Error(), "", nil, nil)
	}

	if modeRaw == "" {
		if cfg.DefaultMode != "" {
			modeRaw = cfg.DefaultMode
		} else {
			modeRaw = string(types.ModeStage)
		}
	}
	mode := types.CleanMode(strings.ToLower(strings.TrimSpace(modeRaw)))
	switch mode {
	case types.ModeStage, types.ModeTrash, types.ModePermanent:
	default:
		return ic.WriteError(types.ErrInvalidArgument, false, fmt.Sprintf("invalid --mode %q", modeRaw), "Valid modes: stage, trash, permanent", map[string]any{"valid_modes": []string{"stage", "trash", "permanent"}}, nil)
	}

	if !dryRun && mode == types.ModePermanent && planID == "" && !yes && ic.NoInput {
		return ic.WriteError(
			types.ErrPlanRequired,
			false,
			"permanent cleanup in non-interactive mode requires --plan <plan_id> (or --yes)",
			"Generate a fingerprinted plan first to verify exact targets before permanent deletion.",
			nil,
			[]string{ic.BinPath + " plan --json"},
		)
	}

	var extraRules []string
	if ruleFile != "" {
		extraRules = append(extraRules, config.ExpandHome(ruleFile))
	}
	eng, err := rules.LoadEngine(paths.RulesDir, extraRules, cfg.DisabledRules)
	if err != nil {
		return ic.WriteError(types.ErrRuleValidation, false, err.Error(), "", nil, nil)
	}

	onlyRules := make(map[string]bool)
	if onlyRulesRaw != "" {
		knownIDs := make([]string, 0, len(eng.Rules()))
		knownSet := make(map[string]bool)
		for _, r := range eng.Rules() {
			knownIDs = append(knownIDs, r.ID)
			knownSet[r.ID] = true
		}
		for _, r := range strings.Split(onlyRulesRaw, ",") {
			t := strings.TrimSpace(r)
			if t == "" {
				continue
			}
			if !knownSet[t] {
				sim := SuggestSimilar(t, knownIDs)
				return ic.WriteError(
					types.ErrInvalidArgument,
					false,
					fmt.Sprintf("unknown rule ID %q in --only-rules", t),
					"Inspect loaded rule IDs with 'disksweep rules list'.",
					map[string]any{"similar_rule_ids": sim},
					[]string{ic.BinPath + " rules list"},
				)
			}
			onlyRules[t] = true
		}
	}

	var planRec types.PlanRecord
	if planID != "" {
		planRec, err = cleaner.LoadPlan(paths, planID)
		if err != nil {
			return ic.WriteError(
				types.ErrNotFound,
				false,
				fmt.Sprintf("plan %q not found: %v", planID, err),
				"Run 'disksweep plan' to generate a fresh plan ID.",
				nil,
				[]string{ic.BinPath + " plan"},
			)
		}
	} else {
		if minAgeRaw == "" {
			if cfg.DefaultMinAge != "" {
				minAgeRaw = cfg.DefaultMinAge
			} else {
				minAgeRaw = "72h"
			}
		}
		minAge, err := types.ParseDurationHuman(minAgeRaw)
		if err != nil {
			return ic.WriteError(types.ErrInvalidArgument, false, err.Error(), "", nil, nil)
		}
		var explicitRoots []string
		if rootsFlag != "" {
			explicitRoots = append(explicitRoots, rootsFlag)
		}
		explicitRoots = append(explicitRoots, fs.Args()...)
		incSys := !noSysCaches
		if cfg.IncludeSystemCaches != nil && !noSysCaches {
			incSys = *cfg.IncludeSystemCaches
		}
		roots := discovery.DiscoverRoots(explicitRoots, cfg, incSys)
		rep, err := scanner.Run(scanner.Options{
			Roots:        roots,
			Engine:       eng,
			UserConfig:   cfg,
			MinAge:       minAge,
			MinSizeBytes: 0,
			IncludeDeps:  includeDeps,
			Limit:        0,
		})
		if err != nil {
			return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
		}
		planRec = cleaner.BuildPlanFromReport(rep, includeDeps)
	}

	if !dryRun && planID == "" && !yes && !ic.NoInput {
		_, _ = fmt.Fprintf(ic.Stdout, "About to %s %d items (%s). Proceed? [y/N]: ",
			mode, planRec.ItemCount, planRec.TotalHuman)
		reader := bufio.NewReader(os.Stdin)
		ans, _ := reader.ReadString('\n')
		ans = strings.ToLower(strings.TrimSpace(ans))
		if ans != "y" && ans != "yes" {
			_, _ = fmt.Fprintln(ic.Stdout, "Aborted.")
			return types.ExitSuccess
		}
	}

	cleanRep, err := cleaner.Execute(cleaner.ExecuteOptions{
		Paths:             paths,
		Config:            cfg,
		Plan:              planRec,
		Mode:              mode,
		DryRun:            dryRun,
		FreshFromLiveScan: planID == "",
		OnlyRules:         onlyRules,
		BinPath:           ic.BinPath,
	})
	if err != nil {
		return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
	}

	// Surface total failure as non-zero error envelope rather than silent exit 0
	if cleanRep.FailedCount > 0 && cleanRep.ProcessedCount == 0 {
		firstReason := "all target items failed"
		for _, o := range cleanRep.Outcomes {
			if o.Action == "failed" {
				firstReason = fmt.Sprintf("%s: %s", o.Path, o.Reason)
				break
			}
		}
		return ic.WriteError(types.ErrWriteFailed, false, firstReason, "Check filesystem permissions or active locks.", map[string]any{"report": cleanRep}, nil)
	}

	if ic.JSONMode {
		return ic.WriteSuccess(cleanRep, cleanRep.FailedCount > 0)
	}

	label := string(cleanRep.Mode)
	if cleanRep.DryRun {
		label = "dry-run (" + label + ")"
	}
	_, _ = fmt.Fprintf(ic.Stdout, "Clean [%s] status=%s run=%s: processed=%d (%s), skipped=%d, failed=%d\n",
		label, cleanRep.Status, cleanRep.RunID, cleanRep.ProcessedCount, cleanRep.EstimatedHuman, cleanRep.SkippedCount, cleanRep.FailedCount)
	if !cleanRep.DryRun {
		_, _ = fmt.Fprintf(ic.Stdout, "Disk Free: %s -> %s (delta %s)\n",
			types.HumanUintBytes(cleanRep.DiskFreeBefore),
			types.HumanUintBytes(cleanRep.DiskFreeAfter),
			cleanRep.DiskDeltaHuman)
	}
	if cleanRep.RestoreCommand != "" {
		_, _ = fmt.Fprintf(ic.Stdout, "Undo anytime: %s\n", ic.Color("1;36", cleanRep.RestoreCommand))
	}
	if cleanRep.FailedCount > 0 {
		return types.ExitPartial
	}
	return types.ExitSuccess
}

func runRestore(ic IOContext, args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		if len(args) > 0 {
			_, _ = fmt.Fprintln(ic.Stdout, "[risk: write_local] Usage: disksweep restore <run_id>")
			return types.ExitSuccess
		}
		return ic.WriteError(types.ErrInvalidArgument, false, "missing <run_id>", "List available staged runs with 'disksweep staging list'.", nil, []string{ic.BinPath + " staging list"})
	}
	if len(args) > 1 {
		return ic.WriteError(types.ErrInvalidArgument, false, fmt.Sprintf("restore accepts exactly 1 run_id (got %d)", len(args)), "", nil, []string{ic.BinPath + " staging list"})
	}
	paths, err := config.ResolvePaths()
	if err != nil {
		return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
	}
	res, err := cleaner.RestoreStagingRun(paths, args[0])
	if err != nil {
		return ic.WriteError(types.ErrNotFound, false, err.Error(), "", nil, []string{ic.BinPath + " staging list"})
	}
	if ic.JSONMode {
		return ic.WriteSuccess(res, len(res.SkippedPaths) > 0)
	}
	_, _ = fmt.Fprintf(ic.Stdout, "Restore [%s] %s: restored %d items (%s).\n", res.Status, res.RunID, res.RestoredCount, res.RestoredHuman)
	for _, sp := range res.SkippedPaths {
		_, _ = fmt.Fprintf(ic.Stdout, "  Skipped: %s\n", sp)
	}
	if len(res.SkippedPaths) > 0 {
		return types.ExitPartial
	}
	return types.ExitSuccess
}

func runStaging(ic IOContext, args []string) int {
	paths, err := config.ResolvePaths()
	if err != nil {
		return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
	}
	sub := "list"
	var subRest []string
	if len(args) > 0 {
		sub = args[0]
		subRest = args[1:]
	}
	if sub == "-h" || sub == "--help" {
		_, _ = fmt.Fprintln(ic.Stdout, "Usage: disksweep staging <list|purge> [run_id|--all]")
		return types.ExitSuccess
	}
	switch sub {
	case "list", "ls":
		if handled, code := rejectExtraPositionals(ic, "staging list", subRest); handled {
			return code
		}
		runs, err := cleaner.ListStagingRuns(paths)
		if err != nil {
			return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
		}
		if ic.JSONMode {
			return ic.WriteSuccess(map[string]any{"runs": runs, "count": len(runs)}, false)
		}
		if len(runs) == 0 {
			_, _ = fmt.Fprintln(ic.Stdout, "No staged runs.")
			return types.ExitSuccess
		}
		rows := make([][]string, 0, len(runs))
		for _, r := range runs {
			state := "staged"
			if r.Restored {
				state = "restored"
			}
			rows = append(rows, []string{r.RunID, r.CreatedAt, strconv.Itoa(len(r.Items)), r.TotalHuman, state})
		}
		RenderTable(ic.Stdout, []string{"RUN_ID", "CREATED_AT", "ITEMS", "SIZE", "STATE"}, rows)
		return types.ExitSuccess

	case "purge":
		purgeAll := false
		var targets []string
		for _, a := range subRest {
			if a == "--all" {
				purgeAll = true
			} else if a == "-h" || a == "--help" {
				_, _ = fmt.Fprintln(ic.Stdout, "Usage: disksweep staging purge <run_id>|--all")
				return types.ExitSuccess
			} else if strings.HasPrefix(a, "-") {
				return ic.WriteError(types.ErrInvalidArgument, false, fmt.Sprintf("unknown flag %q", a), "", nil, []string{ic.BinPath + " staging list"})
			} else {
				targets = append(targets, a)
			}
		}
		if (!purgeAll && len(targets) == 0) || len(targets) > 1 {
			return ic.WriteError(types.ErrInvalidArgument, false, "specify a single <run_id> or --all", "", nil, []string{ic.BinPath + " staging list"})
		}
		targetID := ""
		if len(targets) == 1 {
			targetID = targets[0]
		}
		res, err := cleaner.PurgeStaging(paths, targetID, purgeAll)
		if err != nil {
			return ic.WriteError(types.ErrNotFound, false, err.Error(), "", nil, []string{ic.BinPath + " staging list"})
		}
		if ic.JSONMode {
			return ic.WriteSuccess(res, false)
		}
		_, _ = fmt.Fprintf(ic.Stdout, "Purged %d staging run(s), reclaimed %s (disk delta %s).\n",
			len(res.PurgedRuns), res.ReclaimedHuman, res.DiskDeltaHuman)
		return types.ExitSuccess

	default:
		sim := SuggestSimilar(sub, []string{"list", "purge"})
		return ic.WriteError(types.ErrInvalidArgument, false, fmt.Sprintf("unknown staging subcommand %q", sub), "", map[string]any{"available_subcommands": []string{"list", "purge"}, "similar_subcommands": sim}, []string{ic.BinPath + " staging list"})
	}
}

func runRules(ic IOContext, args []string) int {
	paths, err := config.ResolvePaths()
	if err != nil {
		return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
	}
	cfg, _ := config.LoadUserConfig(paths)
	eng, err := rules.LoadEngine(paths.RulesDir, nil, cfg.DisabledRules)
	if err != nil {
		return ic.WriteError(types.ErrRuleValidation, false, err.Error(), "", nil, nil)
	}

	sub := "list"
	var subRest []string
	if len(args) > 0 {
		sub = args[0]
		subRest = args[1:]
	}
	if sub == "-h" || sub == "--help" {
		_, _ = fmt.Fprintln(ic.Stdout, "Usage: disksweep rules <list|explain|validate|template|init-custom>")
		return types.ExitSuccess
	}
	switch sub {
	case "list", "ls":
		if handled, code := rejectExtraPositionals(ic, "rules list", subRest); handled {
			return code
		}
		loaded := eng.Rules()
		if ic.JSONMode {
			return ic.WriteSuccess(map[string]any{"count": len(loaded), "rules_dir": paths.RulesDir, "rules": loaded}, false)
		}
		rows := make([][]string, 0, len(loaded))
		for _, r := range loaded {
			kind := r.TargetKind
			if kind == "" {
				kind = "dir"
			}
			rows = append(rows, []string{r.ID, r.Ecosystem, kind, string(r.Tier), strconv.Itoa(r.Priority), r.Source, r.Name})
		}
		RenderTable(ic.Stdout, []string{"RULE_ID", "ECOSYSTEM", "KIND", "TIER", "PRIORITY", "SOURCE", "NAME"}, rows)
		return types.ExitSuccess

	case "explain":
		if len(subRest) != 1 {
			return ic.WriteError(types.ErrInvalidArgument, false, "usage: disksweep rules explain <path>", "", nil, nil)
		}
		target := config.ExpandHome(subRest[0])
		winner, steps := eng.Explain(target, "")
		if ic.JSONMode {
			return ic.WriteSuccess(map[string]any{
				"path":    target,
				"matched": winner.Matched,
				"winner":  winner,
				"steps":   steps,
			}, false)
		}
		if winner.Matched {
			_, _ = fmt.Fprintf(ic.Stdout, "MATCHED: %s (%s, tier=%s)\nEvidence: %s\n",
				winner.Rule.ID, winner.Rule.Name, winner.Rule.Tier, winner.Evidence)
		} else {
			_, _ = fmt.Fprintf(ic.Stdout, "NO RULE MATCHED for %s\n", target)
		}
		return types.ExitSuccess

	case "validate":
		if len(subRest) != 1 {
			return ic.WriteError(types.ErrInvalidArgument, false, "usage: disksweep rules validate <rule_file.jsonc>", "", nil, nil)
		}
		fpath := config.ExpandHome(subRest[0])
		raw, err := os.ReadFile(fpath)
		if err != nil {
			return ic.WriteError(types.ErrNotFound, false, err.Error(), "", nil, nil)
		}
		parsed, err := rules.ParseRuleBytes(raw, fpath)
		if err != nil {
			return ic.WriteError(types.ErrRuleValidation, false, err.Error(), "", nil, []string{ic.BinPath + " schema"})
		}
		if ic.JSONMode {
			return ic.WriteSuccess(map[string]any{"valid": true, "file": fpath, "rule_count": len(parsed)}, false)
		}
		_, _ = fmt.Fprintf(ic.Stdout, "Valid: %d rule(s) in %s\n", len(parsed), fpath)
		return types.ExitSuccess

	case "template", "init-custom":
		if handled, code := rejectExtraPositionals(ic, "rules "+sub, subRest); handled {
			return code
		}
		tpl := rules.CustomRuleTemplate()
		if sub == "init-custom" {
			if err := os.MkdirAll(paths.RulesDir, 0o755); err != nil {
				return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
			}
			dest := filepath.Join(paths.RulesDir, "custom.example.jsonc")
			if _, err := os.Lstat(dest); err == nil {
				return ic.WriteError(types.ErrOutputExists, false, "example file already exists: "+dest, "", nil, nil)
			}
			if err := os.WriteFile(dest, []byte(tpl), 0o644); err != nil {
				return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
			}
			if ic.JSONMode {
				return ic.WriteSuccess(map[string]any{"created": dest}, false)
			}
			_, _ = fmt.Fprintf(ic.Stdout, "Created custom rule template at %s\n", dest)
			return types.ExitSuccess
		}
		if ic.JSONMode {
			return ic.WriteSuccess(map[string]any{"template": tpl}, false)
		}
		_, _ = fmt.Fprint(ic.Stdout, tpl)
		return types.ExitSuccess

	default:
		sim := SuggestSimilar(sub, []string{"list", "explain", "validate", "template", "init-custom"})
		return ic.WriteError(types.ErrInvalidArgument, false, fmt.Sprintf("unknown rules subcommand %q", sub), "", map[string]any{"available_subcommands": []string{"list", "explain", "validate", "template", "init-custom"}, "similar_subcommands": sim}, []string{ic.BinPath + " rules list"})
	}
}

func runAudit(ic IOContext, args []string) int {
	paths, err := config.ResolvePaths()
	if err != nil {
		return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
	}
	sub := "list"
	var subRest []string
	if len(args) > 0 {
		sub = args[0]
		subRest = args[1:]
	}
	if sub == "-h" || sub == "--help" {
		_, _ = fmt.Fprintln(ic.Stdout, "Usage: disksweep audit <list|verify>")
		return types.ExitSuccess
	}
	switch sub {
	case "list", "ls":
		if handled, code := rejectExtraPositionals(ic, "audit list", subRest); handled {
			return code
		}
		entries, err := cleaner.ReadAuditEntries(paths, 50)
		if err != nil {
			return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
		}
		if ic.JSONMode {
			return ic.WriteSuccess(map[string]any{"entries": entries, "count": len(entries)}, false)
		}
		if len(entries) == 0 {
			_, _ = fmt.Fprintln(ic.Stdout, "No audit entries recorded yet.")
			return types.ExitSuccess
		}
		rows := make([][]string, 0, len(entries))
		for _, e := range entries {
			rows = append(rows, []string{
				strconv.Itoa(e.Seq),
				e.Timestamp,
				e.Action,
				e.Mode,
				strconv.Itoa(e.ItemCount),
				types.HumanBytes(e.BytesAffected),
				e.Hash[:12],
			})
		}
		RenderTable(ic.Stdout, []string{"SEQ", "TIMESTAMP", "ACTION", "MODE", "ITEMS", "BYTES", "HASH12"}, rows)
		return types.ExitSuccess

	case "verify":
		if handled, code := rejectExtraPositionals(ic, "audit verify", subRest); handled {
			return code
		}
		count, err := cleaner.VerifyAuditChain(paths)
		if err != nil {
			return ic.WriteError(types.ErrAuditChainBroken, false, err.Error(), "", map[string]any{"verified_before_error": count}, nil)
		}
		if ic.JSONMode {
			return ic.WriteSuccess(map[string]any{"verified": true, "entries_checked": count, "audit_file": paths.AuditFile}, false)
		}
		_, _ = fmt.Fprintf(ic.Stdout, "Audit hash chain OK (%d entries verified).\n", count)
		return types.ExitSuccess

	default:
		sim := SuggestSimilar(sub, []string{"list", "verify"})
		return ic.WriteError(types.ErrInvalidArgument, false, fmt.Sprintf("unknown audit subcommand %q", sub), "", map[string]any{"available_subcommands": []string{"list", "verify"}, "similar_subcommands": sim}, []string{ic.BinPath + " audit list", ic.BinPath + " audit verify"})
	}
}

func runDoctor(ic IOContext, args []string) int {
	if handled, code := rejectExtraPositionals(ic, "doctor", args); handled {
		return code
	}
	paths, err := config.ResolvePaths()
	if err != nil {
		return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
	}
	cfg, cfgErr := config.LoadUserConfig(paths)
	eng, rulesErr := rules.LoadEngine(paths.RulesDir, nil, cfg.DisabledRules)
	roots := discovery.DiscoverRoots(nil, cfg, true)
	home, _ := os.UserHomeDir()
	du, _ := platform.GetDiskUsage(home)
	busy := platform.SnapshotBusyBuildProcesses()
	auditCount, auditErr := cleaner.VerifyAuditChain(paths)

	ruleCount := 0
	if eng != nil {
		ruleCount = len(eng.Rules())
	}
	healthy := cfgErr == nil && rulesErr == nil && auditErr == nil
	payload := map[string]any{
		"healthy":                healthy,
		"config_dir":             paths.BaseDir,
		"custom_rules_dir":       paths.RulesDir,
		"staging_dir":            paths.StagingDir,
		"loaded_rules":           ruleCount,
		"auto_discovered_roots":  len(roots),
		"roots":                  roots,
		"disk":                   du,
		"active_build_processes": busy,
		"audit_entries_verified": auditCount,
	}
	if cfgErr != nil {
		payload["config_error"] = cfgErr.Error()
	}
	if rulesErr != nil {
		payload["rules_error"] = rulesErr.Error()
	}
	if auditErr != nil {
		payload["audit_error"] = auditErr.Error()
	}

	if ic.JSONMode {
		return ic.WriteSuccess(payload, !healthy)
	}
	statusStr := ic.Color("32", "HEALTHY")
	if !healthy {
		statusStr = ic.Color("31", "ISSUES_FOUND")
	}
	_, _ = fmt.Fprintf(ic.Stdout, "disksweep doctor: %s\n", statusStr)
	_, _ = fmt.Fprintf(ic.Stdout, "  Config Dir:         %s\n", paths.BaseDir)
	_, _ = fmt.Fprintf(ic.Stdout, "  Custom Rules Dir:   %s (%d active rules)\n", paths.RulesDir, ruleCount)
	_, _ = fmt.Fprintf(ic.Stdout, "  Auto Roots Found:   %d\n", len(roots))
	_, _ = fmt.Fprintf(ic.Stdout, "  Disk Free:          %s / %s\n", du.FreeHuman, du.TotalHuman)
	_, _ = fmt.Fprintf(ic.Stdout, "  Active Build Procs: %d\n", len(busy))
	_, _ = fmt.Fprintf(ic.Stdout, "  Audit Hash Chain:   %d entries verified\n", auditCount)
	return types.ExitSuccess
}

func runSchema(ic IOContext, args []string) int {
	if handled, code := rejectExtraPositionals(ic, "schema", args); handled {
		return code
	}
	schema := map[string]any{
		"$schema":     "https://json-schema.org/draft/2020-12/schema",
		"title":       "DisksweepRuleFile",
		"description": "Custom declarative artifact detection rules for disksweep (~/.config/disksweep/rules.d/*.jsonc)",
		"type":        "object",
		"required":    []string{"version", "rules"},
		"properties": map[string]any{
			"version": map[string]any{"type": "integer", "const": 1},
			"rules": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type":     "object",
					"required": []string{"id", "name", "ecosystem", "tier", "priority"},
					"properties": map[string]any{
						"id":                         map[string]any{"type": "string"},
						"name":                       map[string]any{"type": "string"},
						"ecosystem":                  map[string]any{"type": "string"},
						"tier":                       map[string]any{"type": "string", "enum": []string{"safe", "reinstallable", "review"}},
						"target_kind":                map[string]any{"type": "string", "enum": []string{"dir", "file"}},
						"priority":                   map[string]any{"type": "integer"},
						"enabled":                    map[string]any{"type": "boolean"},
						"root_kinds":                 map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"dir_names":                  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"dir_prefixes":               map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"dir_suffixes":               map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"file_suffixes":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"parent_dir_names":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"parent_markers":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"interior_any":               map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"interior_globs_also":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"interior_all":               map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"forbid_source_exts":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"verify_xcode_derived_plist": map[string]any{"type": "boolean"},
						"verify_executable_magic":    map[string]any{"type": "boolean"},
						"min_size_bytes":             map[string]any{"type": "integer"},
						"description":                map[string]any{"type": "string"},
					},
				},
			},
		},
	}
	if ic.JSONMode {
		return ic.WriteSuccess(schema, false)
	}
	raw, _ := json.MarshalIndent(schema, "", "  ")
	_, _ = fmt.Fprintln(ic.Stdout, string(raw))
	return types.ExitSuccess
}

func parseByteSize(raw string) (int64, error) {
	s := strings.TrimSpace(strings.ToUpper(raw))
	if s == "" || s == "0" || s == "0B" {
		return 0, nil
	}
	units := []struct {
		suffix string
		mult   int64
	}{
		{"TIB", 1024 * 1024 * 1024 * 1024},
		{"TB", 1024 * 1024 * 1024 * 1024},
		{"GIB", 1024 * 1024 * 1024},
		{"GB", 1024 * 1024 * 1024},
		{"MIB", 1024 * 1024},
		{"MB", 1024 * 1024},
		{"KIB", 1024},
		{"KB", 1024},
		{"B", 1},
	}
	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			numPart := strings.TrimSpace(strings.TrimSuffix(s, u.suffix))
			val, err := strconv.ParseFloat(numPart, 64)
			if err != nil || val < 0 {
				return 0, fmt.Errorf("invalid number %q", numPart)
			}
			return int64(val * float64(u.mult)), nil
		}
	}
	val, err := strconv.ParseInt(s, 10, 64)
	if err != nil || val < 0 {
		return 0, err
	}
	return val, nil
}
