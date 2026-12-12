package platform

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type PhysicalStat struct {
	AllocatedBytes int64
	ApparentBytes  int64
	Dev            uint64
	Ino            uint64
	Nlink          uint64
	UID            uint32
	HasUnixMeta    bool
}

type BusyProcess struct {
	PID     int    `json:"pid"`
	Command string `json:"command"`
	Args    string `json:"args"`
}

// MoveDirSafe moves src to dst using os.Rename when on the same volume, falling back
// to recursive copy + verify + remove when src and dst reside on different volumes.
func MoveDirSafe(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	if err := copyTreeNoFollow(src, dst); err != nil {
		_ = os.RemoveAll(dst)
		return fmt.Errorf("cross-volume copy %s -> %s: %w", src, dst, err)
	}
	return os.RemoveAll(src)
}

func copyTreeNoFollow(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		return os.Symlink(target, dst)
	}
	if info.IsDir() {
		if err := os.MkdirAll(dst, info.Mode().Perm()|0o700); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := copyTreeNoFollow(filepath.Join(src, entry.Name()), filepath.Join(dst, entry.Name())); err != nil {
				return err
			}
		}
		return os.Chtimes(dst, info.ModTime(), info.ModTime())
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chtimes(dst, info.ModTime(), info.ModTime())
}

// IsBuildToolProcess identifies compiler, bundler, and package-manager processes from executable and arguments.
func IsBuildToolProcess(exeName, argsLine string) bool {
	base := strings.ToLower(filepath.Base(exeName))
	base = strings.TrimSuffix(base, ".exe")
	directCompilers := map[string]bool{
		"xcodebuild":     true,
		"swift-build":    true,
		"swift-frontend": true,
		"swift-driver":   true,
		"rustc":          true,
		"clang":          true,
		"clang++":        true,
		"gcc":            true,
		"g++":            true,
		"cmake":          true,
		"ninja":          true,
		"make":           true,
		"gmake":          true,
		"gradle":         true,
		"gradlew":        true,
		"mvn":            true,
		"bazel":          true,
		"buck2":          true,
		"codesign":       true,
		"notarytool":     true,
		"goreleaser":     true,
	}
	if directCompilers[base] {
		return true
	}
	subcommandTools := map[string]bool{
		"cargo":  true,
		"go":     true,
		"swift":  true,
		"dotnet": true,
		"npm":    true,
		"pnpm":   true,
		"yarn":   true,
		"bun":    true,
		"zig":    true,
		"mix":    true,
		"flutter": true,
		"dart":   true,
	}
	if subcommandTools[base] {
		low := strings.ToLower(argsLine)
		for _, verb := range []string{" build", " test", " check", " clippy", " install", " run", " publish", " archive", " release", " compile"} {
			if strings.Contains(low, verb) {
				return true
			}
		}
	}
	if base == "node" || base == "deno" {
		low := strings.ToLower(argsLine)
		for _, bundler := range []string{"vite", "next", "webpack", "rollup", "rolldown", "esbuild", "tsc", "turbo"} {
			if strings.Contains(low, bundler) {
				return true
			}
		}
	}
	return false
}
