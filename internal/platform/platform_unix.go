//go:build !windows

package platform

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"disksweep/internal/types"
)

func GetDiskUsage(targetPath string) (types.DiskUsage, error) {
	if targetPath == "" {
		targetPath = "/"
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(targetPath, &st); err != nil {
		return types.DiskUsage{}, err
	}
	bsize := uint64(st.Bsize)
	total := uint64(st.Blocks) * bsize
	free := uint64(st.Bavail) * bsize
	var used uint64
	if total > free {
		used = total - free
	}
	pct := 0.0
	if total > 0 {
		pct = math.Round((float64(used)/float64(total))*1000.0) / 10.0
	}
	return types.DiskUsage{
		Path:        targetPath,
		TotalBytes:  total,
		FreeBytes:   free,
		UsedBytes:   used,
		FreeHuman:   types.HumanUintBytes(free),
		TotalHuman:  types.HumanUintBytes(total),
		UsedPercent: pct,
	}, nil
}

func FilePhysicalStat(info os.FileInfo) PhysicalStat {
	apparent := info.Size()
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		alloc := int64(st.Blocks) * 512
		if alloc == 0 && apparent > 0 && info.Mode().IsRegular() {
			// Inline small files on some filesystems report 0 blocks; preserve non-zero attribution.
			alloc = apparent
		}
		return PhysicalStat{
			AllocatedBytes: alloc,
			ApparentBytes:  apparent,
			Dev:            uint64(st.Dev),
			Ino:            uint64(st.Ino),
			Nlink:          uint64(st.Nlink),
			UID:            uint32(st.Uid),
			HasUnixMeta:    true,
		}
	}
	return PhysicalStat{
		AllocatedBytes: apparent,
		ApparentBytes:  apparent,
		Nlink:          1,
	}
}

func CurrentUID() (uint32, bool) {
	return uint32(os.Getuid()), true
}

func ProtectedSystemPrefixes(home string) []string {
	prefixes := []string{
		"/System",
		"/Applications",
		"/usr",
		"/bin",
		"/sbin",
		"/etc",
		"/dev",
		"/proc",
		"/sys",
		"/boot",
		"/opt/homebrew",
		"/usr/local",
	}
	if home != "" {
		for _, sub := range []string{"Desktop", "Documents", "Downloads", "Pictures", "Music", "Movies", "Videos", "Public"} {
			prefixes = append(prefixes, filepath.Join(home, sub))
		}
	}
	return prefixes
}

func DefaultSystemCacheRoots(home string) []types.RootInfo {
	var roots []types.RootInfo
	if runtime.GOOS == "darwin" && home != "" {
		xcodeDD := filepath.Join(home, "Library", "Developer", "Xcode", "DerivedData")
		if isRealDir(xcodeDD) {
			roots = append(roots, types.RootInfo{Path: xcodeDD, Kind: "system_cache", Source: "auto"})
		}
		xcodeMCP := filepath.Join(home, "Library", "Developer", "XcodeBuildMCP")
		if isRealDir(xcodeMCP) {
			roots = append(roots, types.RootInfo{Path: xcodeMCP, Kind: "system_cache", Source: "auto"})
		}
	}

	// XDG / ~/.cache release & build pools
	cacheBase := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME"))
	if cacheBase == "" && home != "" {
		cacheBase = filepath.Join(home, ".cache")
	}
	if isRealDir(cacheBase) {
		if entries, err := os.ReadDir(cacheBase); err == nil {
			for _, e := range entries {
				if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
					continue
				}
				low := strings.ToLower(e.Name())
				if low != "go-build" && (strings.HasSuffix(low, "-release") || strings.HasSuffix(low, "-build")) {
					roots = append(roots, types.RootInfo{
						Path:   filepath.Join(cacheBase, e.Name()),
						Kind:   "system_cache",
						Source: "auto",
					})
				}
			}
		}
	}

	// ~/.config/*/development task build pools
	if home != "" {
		cfgBase := filepath.Join(home, ".config")
		if entries, err := os.ReadDir(cfgBase); err == nil {
			for _, e := range entries {
				if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
					continue
				}
				devDir := filepath.Join(cfgBase, e.Name(), "development")
				if isRealDir(devDir) {
					roots = append(roots, types.RootInfo{Path: devDir, Kind: "system_cache", Source: "auto"})
				}
			}
		}
	}

	// Transient user-owned build trees under /private/tmp, /tmp, and $TMPDIR
	seenTmp := make(map[string]bool)
	tmpCandidates := []string{"/private/tmp", "/tmp", os.TempDir()}
	for _, t := range tmpCandidates {
		if t == "" {
			continue
		}
		resolved, err := filepath.EvalSymlinks(t)
		if err != nil {
			resolved = filepath.Clean(t)
		}
		if seenTmp[resolved] || !isRealDir(resolved) {
			continue
		}
		seenTmp[resolved] = true
		roots = append(roots, types.RootInfo{Path: resolved, Kind: "transient_tmp", Source: "auto"})
	}
	return roots
}

func isRealDir(p string) bool {
	info, err := os.Lstat(p)
	if err != nil {
		return false
	}
	return info.IsDir() && (info.Mode()&os.ModeSymlink == 0)
}

func MoveToTrash(src string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", fmt.Errorf("resolve home directory for Trash: %w", err)
	}
	stamp := time.Now().Format("20060102-150405.000")
	baseName := filepath.Base(src)

	if runtime.GOOS == "darwin" {
		trashDir := filepath.Join(home, ".Trash")
		if err := os.MkdirAll(trashDir, 0o700); err != nil {
			return "", err
		}
		dst := uniqueDest(trashDir, baseName, stamp)
		if err := MoveDirSafe(src, dst); err != nil {
			return "", err
		}
		return dst, nil
	}

	// FreeDesktop Trash specification (Linux / BSD)
	dataHome := strings.TrimSpace(os.Getenv("XDG_DATA_HOME"))
	if dataHome == "" {
		dataHome = filepath.Join(home, ".local", "share")
	}
	filesDir := filepath.Join(dataHome, "Trash", "files")
	infoDir := filepath.Join(dataHome, "Trash", "info")
	if err := os.MkdirAll(filesDir, 0o700); err != nil {
		return "", err
	}
	if err := os.MkdirAll(infoDir, 0o700); err != nil {
		return "", err
	}
	dst := uniqueDest(filesDir, baseName, stamp)
	entryName := filepath.Base(dst)
	infoPath := filepath.Join(infoDir, entryName+".trashinfo")
	escapedPath := percentEncodeTrashPath(src)
	infoBody := fmt.Sprintf("[Trash Info]\nPath=%s\nDeletionDate=%s\n",
		escapedPath, time.Now().Format("2006-01-02T15:04:05"))
	if err := os.WriteFile(infoPath, []byte(infoBody), 0o600); err != nil {
		return "", err
	}
	if err := MoveDirSafe(src, dst); err != nil {
		_ = os.Remove(infoPath)
		return "", err
	}
	return dst, nil
}

func uniqueDest(dir, baseName, stamp string) string {
	candidate := filepath.Join(dir, fmt.Sprintf("%s-%s", baseName, stamp))
	for i := 1; ; i++ {
		if _, err := os.Lstat(candidate); os.IsNotExist(err) {
			return candidate
		}
		candidate = filepath.Join(dir, fmt.Sprintf("%s-%s-%d", baseName, stamp, i))
	}
}

func SnapshotBusyBuildProcesses() []BusyProcess {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(ctx, "ps", "-axo", "pid=,comm=,args=")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	var busy []BusyProcess
	for _, rawLine := range bytes.Split(out, []byte("\n")) {
		line := strings.TrimSpace(string(rawLine))
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid == os.Getpid() {
			continue
		}
		comm := fields[1]
		args := strings.Join(fields[1:], " ")
		if IsBuildToolProcess(comm, args) {
			busy = append(busy, BusyProcess{
				PID:     pid,
				Command: filepath.Base(comm),
				Args:    args,
			})
		}
	}
	return busy
}

func percentEncodeTrashPath(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '/' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			_, _ = fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
