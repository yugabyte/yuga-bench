// Package collect gathers facts about the local YugabyteDB node: running
// server processes, their gflags, YSQL/YCQL state and OS configuration.
//
// Everything that touches the host goes through Host (a root directory) and
// Runner (command execution) so that it can be unit-tested against fixture
// directories and so that yuga-bench can run from a container with the host
// filesystem mounted (e.g. --host-root /host).
package collect

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Host gives access to the (possibly relocated) host filesystem.
type Host struct {
	Root string
}

// Path joins p onto the host root.
func (h Host) Path(p string) string {
	if h.Root == "" || h.Root == "/" {
		return p
	}
	return filepath.Join(h.Root, p)
}

// ReadFile reads a host file.
func (h Host) ReadFile(p string) ([]byte, error) { return os.ReadFile(h.Path(p)) }

// Process is a running YugabyteDB process.
type Process struct {
	PID   int
	Kind  string // yb-master, yb-tserver, yugabyted
	Args  []string
	Exe   string
	UID   int
	Umask string // octal, e.g. "0077"; empty if the kernel does not report it
}

// BinDir is the directory of the server binary, used to locate yb-admin.
func (p Process) BinDir() string {
	if p.Exe != "" {
		return filepath.Dir(p.Exe)
	}
	if len(p.Args) > 0 && filepath.IsAbs(p.Args[0]) {
		return filepath.Dir(p.Args[0])
	}
	return ""
}

// FindProcesses scans <root>/proc for yb-master, yb-tserver and yugabyted.
func FindProcesses(h Host) ([]Process, error) {
	procDir := h.Path("/proc")
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w (yuga-bench must run on a Linux node or with --host-root)", procDir, err)
	}
	var out []Process
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(procDir, e.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		args := splitCmdline(raw)
		kind := processKind(args)
		if kind == "" {
			continue
		}
		p := Process{PID: pid, Kind: kind, Args: args, UID: -1}
		if exe, err := os.Readlink(filepath.Join(procDir, e.Name(), "exe")); err == nil {
			// When reading another root (container), exe points into the
			// host namespace; translate it.
			p.Exe = h.Path(strings.TrimSuffix(exe, " (deleted)"))
		}
		if st, err := os.ReadFile(filepath.Join(procDir, e.Name(), "status")); err == nil {
			p.UID, p.Umask = parseStatus(st)
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out, nil
}

func splitCmdline(raw []byte) []string {
	raw = bytes.TrimRight(raw, "\x00")
	parts := bytes.Split(raw, []byte{0})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, string(p))
	}
	return out
}

func processKind(args []string) string {
	if len(args) == 0 {
		return ""
	}
	switch filepath.Base(args[0]) {
	case "yb-master":
		return "yb-master"
	case "yb-tserver":
		return "yb-tserver"
	case "yugabyted":
		return "yugabyted"
	}
	// yugabyted is a Python script: python3 /path/bin/yugabyted start ...
	if strings.HasPrefix(filepath.Base(args[0]), "python") && len(args) > 1 &&
		filepath.Base(args[1]) == "yugabyted" {
		return "yugabyted"
	}
	return ""
}

func parseStatus(st []byte) (uid int, umask string) {
	uid = -1
	sc := bufio.NewScanner(bytes.NewReader(st))
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "Uid:"):
			f := strings.Fields(strings.TrimPrefix(line, "Uid:"))
			if len(f) > 1 {
				// effective uid
				uid, _ = strconv.Atoi(f[1])
			}
		case strings.HasPrefix(line, "Umask:"):
			umask = strings.TrimSpace(strings.TrimPrefix(line, "Umask:"))
		}
	}
	return uid, umask
}

// ParseFlags turns a server command line into a flag map, expanding
// --flagfile in place as gflags does (later values win).
func ParseFlags(h Host, args []string) (map[string]string, []string, error) {
	flags := map[string]string{}
	var files []string
	var errs []string
	if len(args) > 0 {
		args = args[1:]
	}
	applyArgs(h, args, flags, &files, &errs, 0)
	if len(errs) > 0 {
		return flags, files, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return flags, files, nil
}

func applyArgs(h Host, args []string, flags map[string]string, files *[]string, errs *[]string, depth int) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name := strings.TrimLeft(a, "-")
		var val string
		hasVal := false
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			name, val, hasVal = name[:eq], name[eq+1:], true
		} else if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			val, hasVal = args[i+1], true
			i++
		}
		if !hasVal {
			if strings.HasPrefix(name, "no") && len(name) > 2 {
				flags[name[2:]] = "false"
			} else {
				flags[name] = "true"
			}
			continue
		}
		if name == "flagfile" {
			if depth > 5 {
				*errs = append(*errs, "flagfile nesting too deep")
				continue
			}
			for _, f := range strings.Split(val, ",") {
				f = strings.TrimSpace(f)
				if f == "" {
					continue
				}
				*files = append(*files, f)
				data, err := h.ReadFile(f)
				if err != nil {
					*errs = append(*errs, fmt.Sprintf("read flagfile %s: %v", f, err))
					continue
				}
				applyArgs(h, flagfileArgs(data), flags, files, errs, depth+1)
			}
			continue
		}
		flags[name] = val
	}
}

func flagfileArgs(data []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}
