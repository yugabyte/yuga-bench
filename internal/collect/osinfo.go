package collect

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

func jsonUnmarshal(data []byte, out any) error { return json.Unmarshal(data, out) }

func joinHostPort(h, p string) string { return net.JoinHostPort(h, p) }

func pathExists(p string) (bool, error) {
	_, err := os.Stat(p)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// User is an /etc/passwd entry.
type User struct {
	Name  string
	UID   int
	GID   int
	Home  string
	Shell string
}

// Group is an /etc/group entry.
type Group struct {
	Name    string
	GID     int
	Members []string
}

// Users parses /etc/passwd.
func (h Host) Users() ([]User, error) {
	data, err := h.ReadFile("/etc/passwd")
	if err != nil {
		return nil, err
	}
	var out []User
	for _, line := range lines(data) {
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		// A malformed id must not read as 0 (root): skip the entry.
		uid, err1 := parseID(f[2])
		gid, err2 := parseID(f[3])
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, User{Name: f[0], UID: uid, GID: gid, Home: f[5], Shell: f[6]})
	}
	return out, nil
}

// Groups parses /etc/group.
func (h Host) Groups() ([]Group, error) {
	data, err := h.ReadFile("/etc/group")
	if err != nil {
		return nil, err
	}
	var out []Group
	for _, line := range lines(data) {
		f := strings.Split(line, ":")
		if len(f) < 4 {
			continue
		}
		gid, err := parseID(f[2])
		if err != nil {
			continue
		}
		var members []string
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				members = append(members, m)
			}
		}
		out = append(out, Group{Name: f[0], GID: gid, Members: members})
	}
	return out, nil
}

// UserByUID finds a user by uid.
func UserByUID(users []User, uid int) *User {
	for i := range users {
		if users[i].UID == uid {
			return &users[i]
		}
	}
	return nil
}

// GroupsOf lists the groups a user belongs to (primary and supplementary).
func GroupsOf(u User, groups []Group) []string {
	var out []string
	for _, g := range groups {
		if g.GID == u.GID {
			out = append(out, g.Name)
			continue
		}
		for _, m := range g.Members {
			if m == u.Name {
				out = append(out, g.Name)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

func lines(data []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		out = append(out, l)
	}
	return out
}

// SystemdUnit is a unit file that looks like a YugabyteDB service.
type SystemdUnit struct {
	Name     string
	Path     string
	Scope    string // system or user:<name>
	Enabled  bool
	WantedBy []string
}

var unitPatterns = []string{"yb-master", "yb-tserver", "yugabyte", "yugabyted"}

// SystemdUnits finds YugabyteDB unit files and whether they are enabled
// (symlinked into a *.wants directory), both system-wide and per user
// (YugabyteDB Anywhere installs user units for the yugabyte user).
func (h Host) SystemdUnits(users []User) []SystemdUnit {
	type root struct{ dir, scope string }
	roots := []root{
		{"/etc/systemd/system", "system"},
		{"/usr/lib/systemd/system", "system"},
		{"/lib/systemd/system", "system"},
	}
	for _, u := range users {
		if u.Home == "" || u.Home == "/" {
			continue
		}
		roots = append(roots, root{filepath.Join(u.Home, ".config/systemd/user"), "user:" + u.Name})
	}
	seen := map[string]*SystemdUnit{}
	var order []string
	for _, r := range roots {
		entries, err := os.ReadDir(h.Path(r.dir))
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".service") || !matchesAny(name) {
				continue
			}
			key := r.scope + "/" + name
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = &SystemdUnit{Name: name, Path: filepath.Join(r.dir, name), Scope: r.scope}
			order = append(order, key)
		}
		// *.wants symlinks mark enabled units.
		wants, _ := filepath.Glob(h.Path(filepath.Join(r.dir, "*.wants", "*.service")))
		for _, w := range wants {
			name := filepath.Base(w)
			if !matchesAny(name) {
				continue
			}
			key := r.scope + "/" + name
			u, ok := seen[key]
			if !ok {
				u = &SystemdUnit{Name: name, Path: w, Scope: r.scope}
				seen[key] = u
				order = append(order, key)
			}
			u.Enabled = true
			u.WantedBy = append(u.WantedBy, strings.TrimSuffix(filepath.Base(filepath.Dir(w)), ".wants"))
		}
	}
	out := make([]SystemdUnit, 0, len(order))
	for _, k := range order {
		out = append(out, *seen[k])
	}
	return out
}

func matchesAny(name string) bool {
	for _, p := range unitPatterns {
		if strings.Contains(name, p) {
			return true
		}
	}
	return false
}

// SudoRule is a non-comment line from sudoers.
type SudoRule struct {
	File string
	Line string
}

// SudoRules reads /etc/sudoers and /etc/sudoers.d/*. Unreadable files (when
// not running as root) are reported in the error.
func (h Host) SudoRules() ([]SudoRule, error) {
	files := []string{"/etc/sudoers"}
	if entries, err := os.ReadDir(h.Path("/etc/sudoers.d")); err == nil {
		for _, e := range entries {
			if !e.IsDir() && !strings.HasSuffix(e.Name(), "~") && !strings.Contains(e.Name(), ".") {
				files = append(files, "/etc/sudoers.d/"+e.Name())
			}
		}
	}
	var out []SudoRule
	var errs []string
	for _, f := range files {
		data, err := h.ReadFile(f)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		for _, l := range lines(data) {
			if strings.HasPrefix(l, "Defaults") || strings.HasPrefix(l, "@include") || strings.HasPrefix(l, "#include") {
				continue
			}
			out = append(out, SudoRule{File: f, Line: l})
		}
	}
	if len(errs) > 0 {
		return out, errors.New(strings.Join(errs, "; "))
	}
	return out, nil
}

// Container says what kind of container the node is, or "" when it is not
// one (or yuga-bench cannot tell). A container has no init system of its own
// and uses its host's clock, which changes what 1.2 and 1.7 can observe.
func (h Host) Container() string {
	exists := func(p string) bool { _, err := os.Stat(h.Path(p)); return err == nil }
	cgroup, _ := h.ReadFile("/proc/1/cgroup")
	switch {
	case exists("/var/run/secrets/kubernetes.io") || strings.Contains(string(cgroup), "kubepods"):
		return "a Kubernetes pod"
	case exists("/run/.containerenv"):
		return "a Podman container"
	case exists("/.dockerenv") || strings.Contains(string(cgroup), "docker"):
		return "a Docker container"
	case strings.Contains(string(cgroup), "containerd") || strings.Contains(string(cgroup), "libpod"):
		return "a container"
	}
	return ""
}

// TimeSyncProcesses returns running time synchronisation daemons.
func (h Host) TimeSyncProcesses() []string {
	names := map[string]bool{"chronyd": true, "ntpd": true, "systemd-timesyncd": true,
		"ptp4l": true, "phc2sys": true, "openntpd": true, "timemaster": true}
	entries, err := os.ReadDir(h.Path("/proc"))
	if err != nil {
		return nil
	}
	found := map[string]bool{}
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		comm, err := os.ReadFile(filepath.Join(h.Path("/proc"), e.Name(), "comm"))
		if err != nil {
			continue
		}
		c := strings.TrimSpace(string(comm))
		if names[c] {
			found[c] = true
		}
	}
	var out []string
	for k := range found {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// parseID parses a uid or gid, which Linux keeps in 32 bits.
func parseID(s string) (int, error) {
	v, err := strconv.ParseUint(s, 10, 32)
	return int(v), err
}
