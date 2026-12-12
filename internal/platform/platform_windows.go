//go:build windows

package platform

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"disksweep/internal/types"
)

var (
	kernel32              = syscall.NewLazyDLL("kernel32.dll")
	procGetDiskFreeSpaceW = kernel32.NewProc("GetDiskFreeSpaceExW")
)

func GetDiskUsage(targetPath string) (types.DiskUsage, error) {
	if targetPath == "" {
		targetPath = "C:\\"
	}
	abs, err := filepath.Abs(targetPath)
	if err == nil {
		targetPath = abs
	}
	ptr, err := syscall.UTF16PtrFromString(targetPath)
	if err != nil {
		return types.DiskUsage{}, err
	}
	var freeAvail, totalBytes, totalFree uint64
	r1, _, callErr := procGetDiskFreeSpaceW.Call(
		uintptr(unsafe.Pointer(ptr)),
		uintptr(unsafe.Pointer(&freeAvail)),
		uintptr(unsafe.Pointer(&totalBytes)),
		uintptr(unsafe.Pointer(&totalFree)),
	)
	if r1 == 0 {
		return types.DiskUsage{}, callErr
	}
	var used uint64
	if totalBytes > freeAvail {
		used = totalBytes - freeAvail
	}
	pct := 0.0
	if totalBytes > 0 {
		pct = math.Round((float64(used)/float64(totalBytes))*1000.0) / 10.0
	}
	return types.DiskUsage{
		Path:        targetPath,
		TotalBytes:  totalBytes,
		FreeBytes:   freeAvail,
		UsedBytes:   used,
		FreeHuman:   types.HumanUintBytes(freeAvail),
		TotalHuman:  types.HumanUintBytes(totalBytes),
		UsedPercent: pct,
	}, nil
}

func FilePhysicalStat(info os.FileInfo) PhysicalStat {
	size := info.Size()
	alloc := size
	if size > 0 && info.Mode().IsRegular() {
		const cluster = 4096
		alloc = ((size + cluster - 1) / cluster) * cluster
	}
	return PhysicalStat{
		AllocatedBytes: alloc,
		ApparentBytes:  size,
		Nlink:          1,
		HasUnixMeta:    false,
	}
}

func CurrentUID() (uint32, bool) {
	return 0, false
}

func ProtectedSystemPrefixes(home string) []string {
	prefixes := []string{
		`C:\Windows`,
		`C:\Program Files`,
		`C:\Program Files (x86)`,
		`C:\ProgramData`,
	}
	if sysRoot := os.Getenv("SystemRoot"); sysRoot != "" {
		prefixes = append(prefixes, sysRoot)
	}
	if home != "" {
		for _, sub := range []string{"Desktop", "Documents", "Downloads", "Pictures", "Music", "Videos", "OneDrive"} {
			prefixes = append(prefixes, filepath.Join(home, sub))
		}
	}
	return prefixes
}

func DefaultSystemCacheRoots(home string) []types.RootInfo {
	var roots []types.RootInfo
	if tmp := os.TempDir(); tmp != "" {
		if info, err := os.Lstat(tmp); err == nil && info.IsDir() {
			roots = append(roots, types.RootInfo{Path: filepath.Clean(tmp), Kind: "transient_tmp", Source: "auto"})
		}
	}
	if home != "" {
		cacheDir := filepath.Join(home, ".cache")
		if info, err := os.Lstat(cacheDir); err == nil && info.IsDir() {
			if entries, err := os.ReadDir(cacheDir); err == nil {
				for _, e := range entries {
					if !e.IsDir() {
						continue
					}
					low := strings.ToLower(e.Name())
					if low != "go-build" && (strings.HasSuffix(low, "-release") || strings.HasSuffix(low, "-build")) {
						roots = append(roots, types.RootInfo{
							Path:   filepath.Join(cacheDir, e.Name()),
							Kind:   "system_cache",
							Source: "auto",
						})
					}
				}
			}
		}
	}
	return roots
}

func MoveToTrash(src string) (string, error) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, "AppData", "Local")
	}
	trashDir := filepath.Join(base, "disksweep", "Trash")
	if err := os.MkdirAll(trashDir, 0o700); err != nil {
		return "", err
	}
	stamp := time.Now().Format("20060102-150405.000")
	dst := filepath.Join(trashDir, fmt.Sprintf("%s-%s", filepath.Base(src), stamp))
	if err := MoveDirSafe(src, dst); err != nil {
		return "", err
	}
	return dst, nil
}

func SnapshotBusyBuildProcesses() []BusyProcess {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(ctx, "tasklist", "/FO", "CSV", "/NH")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	r := csv.NewReader(bytes.NewReader(out))
	records, err := r.ReadAll()
	if err != nil {
		return nil
	}
	var busy []BusyProcess
	for _, row := range records {
		if len(row) < 2 {
			continue
		}
		exe := row[0]
		pid, _ := strconv.Atoi(strings.TrimSpace(row[1]))
		if IsBuildToolProcess(exe, exe) {
			busy = append(busy, BusyProcess{PID: pid, Command: exe, Args: exe})
		}
	}
	return busy
}
