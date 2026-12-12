package cli

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"disksweep/internal/cleaner"
	"disksweep/internal/config"
	"disksweep/internal/discovery"
	"disksweep/internal/platform"
	"disksweep/internal/rules"
	"disksweep/internal/scanner"
	"disksweep/internal/types"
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
		return runVersion(ic)
	case "scan":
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
		return runSchema(ic)
	default:
		return ic.WriteError(
			types.ErrInvalidArgument,
			false,
			fmt.Sprintf("unknown command %q", sub),
			"Use one of the supported subcommands.",
			map[string]any{
				"available_commands": []string{"scan", "plan", "clean", "restore", "staging", "rules", "audit", "doctor", "schema", "version"},
			},
			[]string{"disksweep scan", "disksweep --help"},
		)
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

// reorderFlagsFirst allows flags to appear before or after positional arguments.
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
  scan        Autonomously discover workspaces & caches, classify artifacts, and measure space
  plan        Generate and save a fingerprinted cleanup plan for read-before-write execution
  clean       Reclaim build caches safely via reversible staging (default), OS Trash, or permanent delete
  restore     Atomically restore a staged cleanup run back to its original paths
  staging     List or permanently purge confirmed staging runs

Extensibility & Governance:
  rules       List loaded rules, explain why a directory matched, validate custom rules, or print a template
  audit       Inspect or cryptographically verify the SHA-256 hash-chained cleanup ledger
  doctor      Verify configuration, rule engine, disk health, and active build processes
  schema      Print JSON Schema for custom rule files (~/.config/disksweep/rules.d/*.jsonc)
  version     Print version and build commit

Global Flags:
  --json       Emit structured {ok, data, error, meta} JSON output (auto-enabled on non-TTY stdout)
  --pretty     Pretty-print JSON output
  --no-color   Disable ANSI colors (also honors NO_COLOR=1)
  --no-input   Disable interactive prompts

Examples:
  disksweep scan
  disksweep scan --roots ~/Projects,~/Work --min-age 7d --include-deps
  disksweep plan --min-age 72h
  disksweep clean --plan <plan_id> --mode stage
  disksweep restore <run_id>
  disksweep rules explain ./my-app/target`)
}

func runVersion(ic IOContext) int {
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

func runScanOrPlan(ic IOContext, args []string, forceSavePlan bool) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var rootsFlag string
	var minAgeRaw string
	var minSizeRaw string
	var includeDeps bool
	var noSysCaches bool
	var ecosystem string
	var statusFilter string
	var limit int
	var workers int
	var maxDepth int
	var ruleFile string
	var savePlan bool
	var outFile string
	var showHelp bool

	fs.StringVar(&rootsFlag, "roots", "", "Comma-separated root directories to scan (default: auto-discover)")
	fs.StringVar(&minAgeRaw, "min-age", "", "Minimum quiet age before marking reclaimable (e.g. 72h, 7d, 0)")
	fs.StringVar(&minSizeRaw, "min-size", "1MB", "Minimum directory size to report (e.g. 0, 512KB, 10MB)")
	fs.BoolVar(&includeDeps, "include-deps", false, "Mark reinstallable dependency trees (node_modules, .venv, Pods) as reclaimable")
	fs.BoolVar(&noSysCaches, "no-system-caches", false, "Skip OS/toolchain cache roots (scan project workspaces only)")
	fs.StringVar(&ecosystem, "ecosystem", "", "Filter by ecosystem (rust, apple-xcode, swift, node, python, jvm, go, ...)")
	fs.StringVar(&statusFilter, "status", "", "Filter by status (reclaimable, active_recent, opt_in_deps, blocked)")
	fs.IntVar(&limit, "limit", 50, "Maximum candidates returned in list (0 = unlimited)")
	fs.IntVar(&workers, "workers", 0, "Concurrent scanner worker count (0 = auto)")
	fs.IntVar(&maxDepth, "max-depth", 6, "Maximum workspace directory recursion depth")
	fs.StringVar(&ruleFile, "rules", "", "Additional custom rule JSON/JSONC file")
	fs.BoolVar(&savePlan, "save-plan", false, "Persist fingerprinted plan for disksweep clean --plan")
	fs.StringVar(&outFile, "out", "", "Write full JSON report to file path")
	fs.BoolVar(&showHelp, "help", false, "Show help")
	fs.BoolVar(&showHelp, "h", false, "Show help")

	boolSet := map[string]bool{
		"--include-deps": true, "--no-system-caches": true, "--save-plan": true, "--help": true, "-h": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolSet)); err != nil {
		return ic.WriteError(types.ErrInvalidArgument, false, err.Error(), "Run disksweep scan --help for valid flags.", nil, []string{"disksweep scan --help"})
	}
	if showHelp {
		_, _ = fmt.Fprintln(ic.Stdout, "Usage: disksweep scan [--roots PATHS] [--min-age 72h] [--min-size 1MB] [--include-deps] [--ecosystem NAME] [--limit 50]")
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
		return ic.WriteError(types.ErrRuleValidation, false, err.Error(), "", nil, []string{"disksweep rules list"})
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
	scanLimit := limit
	if forceSavePlan || savePlan {
		// Need full candidate list to build complete plan before truncating display
		scanLimit = 0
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
		Workers:      workers,
		MaxWalkDepth: maxDepth,
	})
	if err != nil {
		return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
	}

	var planPath string
	if forceSavePlan || savePlan {
		planRec := cleaner.BuildPlanFromReport(rep, includeDeps)
		planPath, err = cleaner.SavePlan(paths, planRec)
		if err != nil {
			return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
		}
		if limit > 0 && len(rep.Candidates) > limit {
			rep.Candidates = rep.Candidates[:limit]
			rep.Summary.ReturnedCandidates = limit
			rep.Summary.Truncated = true
		}
	}

	if outFile != "" {
		rawOut, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(config.ExpandHome(outFile), rawOut, 0o600); err != nil {
			return ic.WriteError(types.ErrInternal, false, fmt.Sprintf("write --out %s: %v", outFile, err), "", nil, nil)
		}
	}

	if ic.JSONMode {
		if forceSavePlan {
			return ic.WriteSuccess(map[string]any{
				"plan_id":   rep.PlanID,
				"plan_file": planPath,
				"report":    rep,
				"next_commands": []string{
					fmt.Sprintf("disksweep clean --plan %s --mode stage", rep.PlanID),
					fmt.Sprintf("disksweep clean --plan %s --mode trash", rep.PlanID),
					fmt.Sprintf("disksweep clean --plan %s --mode permanent", rep.PlanID),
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
	_, _ = fmt.Fprintf(w, "Summary (min-age %s): %s (%d dirs)  |  Recent: %s (%d)  |  Opt-in Deps: %s (%d)  |  Blocked: %s (%d)\n\n",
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
		RenderTable(w, []string{"ECOSYSTEM", "DIRS", "TOTAL_SIZE", "RECLAIMABLE"}, ecoRows)
		_, _ = fmt.Fprintln(w)
	}

	if len(rep.Candidates) == 0 {
		_, _ = fmt.Fprintln(w, "No matching build/cache directories found.")
		return
	}

	rows := make([][]string, 0, len(rep.Candidates))
	home, _ := os.UserHomeDir()
	for _, c := range rep.Candidates {
		dispPath := c.Path
		if home != "" && strings.HasPrefix(dispPath, home+string(os.PathSeparator)) {
			dispPath = "~" + dispPath[len(home):]
		}
		statusCol := c.StatusTag
		switch c.Status {
		case types.StatusReclaimable:
			statusCol = ic.Color("32", "reclaimable")
		case types.StatusActive:
			statusCol = ic.Color("33", c.StatusTag)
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
	if rep.Summary.Truncated {
		_, _ = fmt.Fprintf(w, "\nShowing top %d of %d candidates (pass --limit 0 to view all).\n",
			rep.Summary.ReturnedCandidates, rep.Summary.TotalCandidates)
	}
	if planPath != "" {
		_, _ = fmt.Fprintf(w, "\nSaved Plan ID: %s (%s)\n", ic.Color("1;36", rep.PlanID), planPath)
		_, _ = fmt.Fprintf(w, "  Reversible stage:  disksweep clean --plan %s --mode stage\n", rep.PlanID)
		_, _ = fmt.Fprintf(w, "  Move to OS Trash:  disksweep clean --plan %s --mode trash\n", rep.PlanID)
		_, _ = fmt.Fprintf(w, "  Permanent delete:  disksweep clean --plan %s --mode permanent\n", rep.PlanID)
	} else if rep.Summary.ReclaimableCount > 0 {
		_, _ = fmt.Fprintf(w, "\nNext: run 'disksweep plan' to lock a cleanup plan, or 'disksweep clean --dry-run' to preview.\n")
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
	fs.StringVar(&minAgeRaw, "min-age", "", "Minimum quiet age when scanning live (default: 72h)")
	fs.BoolVar(&includeDeps, "include-deps", false, "Include reinstallable dependency trees")
	fs.BoolVar(&noSysCaches, "no-system-caches", false, "Skip OS/toolchain cache roots")
	fs.StringVar(&onlyRulesRaw, "only-rules", "", "Comma-separated rule IDs to clean")
	fs.StringVar(&ruleFile, "rules", "", "Additional custom rule JSON/JSONC file")
	fs.BoolVar(&showHelp, "help", false, "Show help")
	fs.BoolVar(&showHelp, "h", false, "Show help")

	boolSet := map[string]bool{
		"--dry-run": true, "--yes": true, "--include-deps": true, "--no-system-caches": true, "--help": true, "-h": true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolSet)); err != nil {
		return ic.WriteError(types.ErrInvalidArgument, false, err.Error(), "", nil, []string{"disksweep clean --help"})
	}
	if showHelp {
		_, _ = fmt.Fprintln(ic.Stdout, "Usage: disksweep clean [--plan PLAN_ID] [--mode stage|trash|permanent] [--dry-run] [--min-age 72h] [--only-rules ID1,ID2] [--yes]")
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
		return ic.WriteError(types.ErrInvalidArgument, false, fmt.Sprintf("invalid --mode %q", modeRaw), "Valid modes: stage, trash, permanent", nil, nil)
	}

	// Enforce read-before-write plan token for non-interactive permanent deletion unless --yes is explicit.
	if !dryRun && mode == types.ModePermanent && planID == "" && !yes && ic.NoInput {
		return ic.WriteError(
			types.ErrPlanRequired,
			false,
			"permanent cleanup in non-interactive mode requires --plan <plan_id> (or --yes)",
			"Generate a fingerprinted plan first to verify exact targets before permanent deletion.",
			nil,
			[]string{"disksweep plan --json"},
		)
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
				[]string{"disksweep plan"},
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
		var extraRules []string
		if ruleFile != "" {
			extraRules = append(extraRules, config.ExpandHome(ruleFile))
		}
		eng, err := rules.LoadEngine(paths.RulesDir, extraRules, cfg.DisabledRules)
		if err != nil {
			return ic.WriteError(types.ErrRuleValidation, false, err.Error(), "", nil, nil)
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

	onlyRules := make(map[string]bool)
	if onlyRulesRaw != "" {
		for _, r := range strings.Split(onlyRulesRaw, ",") {
			if t := strings.TrimSpace(r); t != "" {
				onlyRules[t] = true
			}
		}
	}

	// Interactive confirmation when running in a live human TTY without --dry-run / --yes / --plan
	if !dryRun && planID == "" && !yes && !ic.NoInput {
		_, _ = fmt.Fprintf(ic.Stdout, "About to %s %d directories (%s). Proceed? [y/N]: ",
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
		Paths:     paths,
		Config:    cfg,
		Plan:      planRec,
		Mode:      mode,
		DryRun:    dryRun,
		OnlyRules: onlyRules,
	})
	if err != nil {
		return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
	}

	if ic.JSONMode {
		return ic.WriteSuccess(cleanRep, cleanRep.FailedCount > 0)
	}

	label := string(cleanRep.Mode)
	if cleanRep.DryRun {
		label = "dry-run (" + label + ")"
	}
	_, _ = fmt.Fprintf(ic.Stdout, "Clean [%s] Run %s: processed=%d (%s), skipped=%d, failed=%d\n",
		label, cleanRep.RunID, cleanRep.ProcessedCount, cleanRep.EstimatedHuman, cleanRep.SkippedCount, cleanRep.FailedCount)
	if !cleanRep.DryRun {
		_, _ = fmt.Fprintf(ic.Stdout, "Disk Free: %s -> %s (delta %s)\n",
			types.HumanUintBytes(cleanRep.DiskFreeBefore),
			types.HumanUintBytes(cleanRep.DiskFreeAfter),
			cleanRep.DiskDeltaHuman)
	}
	if cleanRep.RestoreCommand != "" {
		_, _ = fmt.Fprintf(ic.Stdout, "Undo anytime: %s\n", ic.Color("1;36", cleanRep.RestoreCommand))
	}
	return types.ExitSuccess
}

func runRestore(ic IOContext, args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		if len(args) > 0 {
			_, _ = fmt.Fprintln(ic.Stdout, "Usage: disksweep restore <run_id>")
			return types.ExitSuccess
		}
		return ic.WriteError(types.ErrInvalidArgument, false, "missing <run_id>", "List available staged runs with 'disksweep staging list'.", nil, []string{"disksweep staging list"})
	}
	paths, err := config.ResolvePaths()
	if err != nil {
		return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
	}
	res, err := cleaner.RestoreStagingRun(paths, args[0])
	if err != nil {
		return ic.WriteError(types.ErrNotFound, false, err.Error(), "", nil, []string{"disksweep staging list"})
	}
	if ic.JSONMode {
		return ic.WriteSuccess(res, len(res.SkippedPaths) > 0)
	}
	_, _ = fmt.Fprintf(ic.Stdout, "Restored %d directories (%s) from %s.\n", res.RestoredCount, res.RestoredHuman, res.RunID)
	for _, sp := range res.SkippedPaths {
		_, _ = fmt.Fprintf(ic.Stdout, "  Skipped: %s\n", sp)
	}
	return types.ExitSuccess
}

func runStaging(ic IOContext, args []string) int {
	paths, err := config.ResolvePaths()
	if err != nil {
		return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
	}
	sub := "list"
	if len(args) > 0 {
		sub = args[0]
	}
	switch sub {
	case "list":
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
		targetID := ""
		for _, a := range args[1:] {
			if a == "--all" {
				purgeAll = true
			} else if !strings.HasPrefix(a, "-") {
				targetID = a
			}
		}
		if !purgeAll && targetID == "" {
			return ic.WriteError(types.ErrInvalidArgument, false, "specify a <run_id> or --all", "", nil, []string{"disksweep staging list"})
		}
		res, err := cleaner.PurgeStaging(paths, targetID, purgeAll)
		if err != nil {
			return ic.WriteError(types.ErrNotFound, false, err.Error(), "", nil, []string{"disksweep staging list"})
		}
		if ic.JSONMode {
			return ic.WriteSuccess(res, false)
		}
		_, _ = fmt.Fprintf(ic.Stdout, "Purged %d staging run(s), reclaimed %s (disk delta %s).\n",
			len(res.PurgedRuns), res.ReclaimedHuman, res.DiskDeltaHuman)
		return types.ExitSuccess

	default:
		return ic.WriteError(types.ErrInvalidArgument, false, fmt.Sprintf("unknown staging subcommand %q", sub), "", nil, []string{"disksweep staging list"})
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
	if len(args) > 0 {
		sub = args[0]
	}
	switch sub {
	case "list":
		loaded := eng.Rules()
		if ic.JSONMode {
			return ic.WriteSuccess(map[string]any{"count": len(loaded), "rules_dir": paths.RulesDir, "rules": loaded}, false)
		}
		rows := make([][]string, 0, len(loaded))
		for _, r := range loaded {
			rows = append(rows, []string{r.ID, r.Ecosystem, string(r.Tier), strconv.Itoa(r.Priority), r.Source, r.Name})
		}
		RenderTable(ic.Stdout, []string{"RULE_ID", "ECOSYSTEM", "TIER", "PRIORITY", "SOURCE", "NAME"}, rows)
		return types.ExitSuccess

	case "explain":
		if len(args) < 2 {
			return ic.WriteError(types.ErrInvalidArgument, false, "usage: disksweep rules explain <directory_path>", "", nil, nil)
		}
		target := config.ExpandHome(args[1])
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
		if len(args) < 2 {
			return ic.WriteError(types.ErrInvalidArgument, false, "usage: disksweep rules validate <rule_file.jsonc>", "", nil, nil)
		}
		fpath := config.ExpandHome(args[1])
		raw, err := os.ReadFile(fpath)
		if err != nil {
			return ic.WriteError(types.ErrNotFound, false, err.Error(), "", nil, nil)
		}
		parsed, err := rules.ParseRuleBytes(raw, fpath)
		if err != nil {
			return ic.WriteError(types.ErrRuleValidation, false, err.Error(), "", nil, []string{"disksweep schema"})
		}
		if ic.JSONMode {
			return ic.WriteSuccess(map[string]any{"valid": true, "file": fpath, "rule_count": len(parsed)}, false)
		}
		_, _ = fmt.Fprintf(ic.Stdout, "Valid: %d rule(s) in %s\n", len(parsed), fpath)
		return types.ExitSuccess

	case "template", "init-custom":
		tpl := rules.CustomRuleTemplate()
		if sub == "init-custom" {
			if err := os.MkdirAll(paths.RulesDir, 0o755); err != nil {
				return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
			}
			dest := filepath.Join(paths.RulesDir, "custom.example.jsonc")
			if _, err := os.Lstat(dest); err == nil {
				return ic.WriteError(types.ErrInvalidArgument, false, "example file already exists: "+dest, "", nil, nil)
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
		_, _ = fmt.Fprint(ic.Stdout, tpl)
		return types.ExitSuccess

	default:
		return ic.WriteError(types.ErrInvalidArgument, false, fmt.Sprintf("unknown rules subcommand %q", sub), "", nil, []string{"disksweep rules list"})
	}
}

func runAudit(ic IOContext, args []string) int {
	paths, err := config.ResolvePaths()
	if err != nil {
		return ic.WriteError(types.ErrInternal, false, err.Error(), "", nil, nil)
	}
	sub := "list"
	if len(args) > 0 {
		sub = args[0]
	}
	switch sub {
	case "list":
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
		return ic.WriteError(types.ErrInvalidArgument, false, fmt.Sprintf("unknown audit subcommand %q", sub), "", nil, []string{"disksweep audit list", "disksweep audit verify"})
	}
}

func runDoctor(ic IOContext, _ []string) int {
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
		"auto_discovered_roots":  roots,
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

func runSchema(ic IOContext) int {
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
						"id":                   map[string]any{"type": "string"},
						"name":                 map[string]any{"type": "string"},
						"ecosystem":            map[string]any{"type": "string"},
						"tier":                 map[string]any{"type": "string", "enum": []string{"safe", "reinstallable", "review"}},
						"priority":             map[string]any{"type": "integer"},
						"enabled":              map[string]any{"type": "boolean"},
						"root_kinds":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"dir_names":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"dir_prefixes":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"dir_suffixes":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"parent_markers":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"interior_any":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"interior_all":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"forbid_source_exts":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"min_size_bytes":       map[string]any{"type": "integer"},
						"description":          map[string]any{"type": "string"},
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
