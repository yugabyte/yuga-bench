package checks

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"github.com/yugabyte/yuga-bench/internal/bench"
	"github.com/yugabyte/yuga-bench/internal/collect"
)

func init() {
	register("package_source", checkPackageSource)
	register("systemd_enabled", checkSystemd)
	register("yb_user_group", checkUserGroup)
	register("supported_version", checkSupportedVersion)
	register("non_root_process", checkNonRoot)
	register("time_sync", checkTimeSync)
	register("process_umask", checkUmask)
	register("sudo_config", checkSudo)
}

func servers(n *collect.Node) []*collect.Server {
	var out []*collect.Server
	if n.Master != nil {
		out = append(out, n.Master)
	}
	if n.TServer != nil {
		out = append(out, n.TServer)
	}
	return out
}

// 1.1
func checkPackageSource(_ context.Context, env *Env, _ *bench.Check) Outcome {
	var ev []string
	if env.Node.Version != "" {
		ev = append(ev, fmt.Sprintf("version %s (from %s)", env.Node.Version, env.Node.VersionSource))
	}
	for _, s := range servers(env.Node) {
		bin := s.Process.Exe
		if bin == "" && len(s.Process.Args) > 0 {
			bin = s.Process.Args[0]
		}
		ev = append(ev, fmt.Sprintf("yb-%s binary: %s", s.Kind, bin))
	}
	return info("Verify the installed package was downloaded from software.yugabyte.com and its checksum matched the published .sha file.", ev...)
}

// 1.2
func checkSystemd(_ context.Context, env *Env, _ *bench.Check) Outcome {
	users, _ := env.Node.Host.Users()
	units := env.Node.Host.SystemdUnits(users)
	var ev []string
	for _, u := range units {
		state := "disabled"
		if u.Enabled {
			state = "enabled (" + strings.Join(u.WantedBy, ",") + ")"
		}
		ev = append(ev, fmt.Sprintf("%s [%s] %s: %s", u.Name, u.Scope, u.Path, state))
	}
	if c := env.Node.Host.Container(); len(units) == 0 && c != "" {
		return info(fmt.Sprintf("This node is %s, which has no systemd. Restarting the servers is the job of the container runtime or orchestrator; confirm its restart policy.", c))
	}
	if len(units) == 0 {
		return warn("No YugabyteDB systemd unit found; the servers may be started by cron, a script or by hand and will not restart on reboot.")
	}
	var missing []string
	for _, role := range env.Node.Roles() {
		covered := false
		for _, u := range units {
			if u.Enabled && (strings.Contains(u.Name, role) || strings.Contains(u.Name, "yugabyted")) {
				covered = true
			}
		}
		if !covered {
			missing = append(missing, "yb-"+role)
		}
	}
	if len(missing) > 0 {
		return warn(fmt.Sprintf("No enabled systemd unit for: %s", strings.Join(missing, ", ")), ev...)
	}
	return pass("An enabled systemd unit exists for every server on this node.", ev...)
}

// 1.4
func checkUserGroup(_ context.Context, env *Env, _ *bench.Check) Outcome {
	users, err := env.Node.Host.Users()
	if err != nil {
		return warn("cannot read /etc/passwd: " + err.Error())
	}
	groups, err := env.Node.Host.Groups()
	if err != nil {
		return warn("cannot read /etc/group: " + err.Error())
	}
	wantUser, wantGroup := env.Policy.String("yb_os_user"), env.Policy.String("yb_os_group")
	var u *collect.User
	for i := range users {
		if users[i].Name == wantUser {
			u = &users[i]
		}
	}
	var ev []string
	var problems []string
	if u == nil {
		problems = append(problems, fmt.Sprintf("OS user %q does not exist", wantUser))
	} else {
		member := collect.GroupsOf(*u, groups)
		ev = append(ev, fmt.Sprintf("user %s uid=%d groups=%s", u.Name, u.UID, strings.Join(member, ",")))
		if u.UID == 0 {
			problems = append(problems, fmt.Sprintf("user %q has uid 0", wantUser))
		}
		found := false
		for _, g := range member {
			if g == wantGroup {
				found = true
			}
		}
		if !found {
			problems = append(problems, fmt.Sprintf("user %q is not a member of group %q", wantUser, wantGroup))
		}
	}
	groupExists := false
	for _, g := range groups {
		if g.Name == wantGroup {
			groupExists = true
		}
	}
	if !groupExists {
		problems = append(problems, fmt.Sprintf("group %q does not exist", wantGroup))
	}
	for _, s := range servers(env.Node) {
		owner := collect.UserByUID(users, s.Process.UID)
		name := strconv.Itoa(s.Process.UID)
		if owner != nil {
			name = owner.Name
		}
		ev = append(ev, fmt.Sprintf("yb-%s (pid %d) runs as %s", s.Kind, s.Process.PID, name))
		if u != nil && s.Process.UID >= 0 && s.Process.UID != u.UID {
			problems = append(problems, fmt.Sprintf("yb-%s runs as %s, not %s", s.Kind, name, wantUser))
		}
	}
	if len(problems) > 0 {
		return fail(strings.Join(problems, "; "), ev...)
	}
	return pass(fmt.Sprintf("Dedicated user %q and group %q exist and run the servers.", wantUser, wantGroup), ev...)
}

// 1.5
func checkSupportedVersion(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	version, source := env.Node.Version, env.Node.VersionSource
	if version == "" && env.YSQL != nil {
		if rows, err := env.YSQL.Query(ctx, "", "SELECT version() AS v"); err == nil && len(rows) == 1 {
			version, source = rows[0]["v"], "SELECT version()"
		}
	}
	if version == "" {
		return warn("could not determine the YugabyteDB version (web UI and YSQL unavailable)")
	}
	series, ok := bench.ParseSeries(version)
	if !ok {
		return warn("unrecognised version string " + version)
	}
	st := env.Releases.Lookup(series, env.Now)
	o := Outcome{Actual: bench.ParseVersion(version), Source: source, Expected: "a supported stable (LTS/STS) series"}
	ev := []string{fmt.Sprintf("running %s (series %s, from %s)", version, series, source),
		"release data: releases.yaml updated " + env.Releases.Updated}
	if st.Release != nil {
		ev = append(ev, fmt.Sprintf("%s %s: released %s, end of maintenance %s, end of life %s",
			st.Release.Series, st.Release.Kind, st.Release.Released, st.Release.EndOfMaintenance, st.Release.EndOfLife))
	}
	o.Evidence = ev
	switch st.State {
	case "supported":
		running := bench.ParseVersion(version)
		switch latest := st.Release.Latest; {
		case latest == "":
			o.State, o.Reason = bench.Pass, fmt.Sprintf("%s is a supported %s series. Confirm it is the latest maintenance release of that series.", series, st.Release.Kind)
		case bench.CompareVersions(running, latest) < 0:
			o.Expected = latest + " or later"
			o.State, o.Reason = bench.Warn, fmt.Sprintf("%s is a supported %s series, but %s is behind its latest patch release %s (as of %s).", series, st.Release.Kind, running, latest, env.Releases.Updated)
		default:
			o.State, o.Reason = bench.Pass, fmt.Sprintf("%s is a supported %s series and %s is its latest patch release known to releases.yaml (updated %s).", series, st.Release.Kind, running, env.Releases.Updated)
		}
	case "extended":
		o.State = bench.Fail
		if !env.Policy.Bool("fail_on_end_of_maintenance") {
			o.State = bench.Warn
		}
		o.Reason = fmt.Sprintf("%s is past end of maintenance (%s); it no longer receives updates.", series, st.Release.EndOfMaintenance)
	case "eol":
		o.State, o.Reason = bench.Fail, fmt.Sprintf("%s is end of life.", series)
	case "preview":
		o.State, o.Reason = bench.Fail, fmt.Sprintf("%s is a preview series, not supported for production.", series)
	case "unknown-newer":
		o.State, o.Reason = bench.Warn, fmt.Sprintf("%s is newer than any series in releases.yaml; update the release data.", series)
	default:
		o.State, o.Reason = bench.Warn, fmt.Sprintf("%s is not listed in releases.yaml.", series)
	}
	return o
}

// 1.6
func checkNonRoot(_ context.Context, env *Env, _ *bench.Check) Outcome {
	users, _ := env.Node.Host.Users()
	groups, _ := env.Node.Host.Groups()
	privileged := env.Policy.Strings("privileged_os_groups")
	var ev, problems []string
	unknown := false
	for _, s := range servers(env.Node) {
		uid := s.Process.UID
		if uid < 0 {
			unknown = true
			ev = append(ev, fmt.Sprintf("yb-%s (pid %d): uid unknown", s.Kind, s.Process.PID))
			continue
		}
		name := strconv.Itoa(uid)
		var member []string
		if u := collect.UserByUID(users, uid); u != nil {
			name = u.Name
			member = collect.GroupsOf(*u, groups)
		}
		ev = append(ev, fmt.Sprintf("yb-%s (pid %d) runs as %s (uid %d) groups=%s", s.Kind, s.Process.PID, name, uid, strings.Join(member, ",")))
		if uid == 0 {
			problems = append(problems, fmt.Sprintf("yb-%s runs as root", s.Kind))
			continue
		}
		for _, g := range member {
			for _, p := range privileged {
				if g == p {
					problems = append(problems, fmt.Sprintf("yb-%s user %s is in privileged group %s", s.Kind, name, g))
				}
			}
		}
	}
	if len(problems) > 0 {
		return fail(strings.Join(problems, "; "), ev...)
	}
	if unknown {
		return warn("could not read the owner of every server process", ev...)
	}
	return pass("All YugabyteDB server processes run as an unprivileged user.", ev...)
}

// 1.7
func checkTimeSync(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	daemons := env.Node.Host.TimeSyncProcesses()
	var ev []string
	if len(daemons) > 0 {
		ev = append(ev, "running: "+strings.Join(daemons, ", "))
	}
	if env.Node.TServer != nil {
		if v, src, ok := env.Node.TServer.Flag("time_source"); ok && v != "" {
			ev = append(ev, fmt.Sprintf("yb-tserver --time_source=%s (%s)", v, src))
		}
	}
	synced := ""
	if env.Node.HostCommands {
		if out, err := env.Node.Runner.Run(ctx, "timedatectl", "show", "-p", "NTPSynchronized", "--value"); err == nil {
			synced = strings.TrimSpace(string(out))
			ev = append(ev, "timedatectl NTPSynchronized="+synced)
		}
		if out, err := env.Node.Runner.Run(ctx, "chronyc", "-n", "tracking"); err == nil {
			for _, l := range strings.Split(string(out), "\n") {
				if strings.HasPrefix(l, "Leap status") || strings.HasPrefix(l, "System time") || strings.HasPrefix(l, "Reference ID") {
					ev = append(ev, "chronyc: "+strings.TrimSpace(l))
				}
				if strings.HasPrefix(l, "Leap status") && strings.Contains(l, "Not synchronised") {
					synced = "no"
				}
			}
		}
	}
	switch c := env.Node.Host.Container(); {
	case len(daemons) == 0 && c != "":
		return warn(fmt.Sprintf("This node is %s: it uses its host's clock, and the host's time synchronization daemon is not visible from inside it. Check time sync on the host.", c), ev...)
	case len(daemons) == 0:
		return fail("No time synchronization daemon (chronyd, ntpd, systemd-timesyncd, ptp4l) is running.", ev...)
	case synced == "no":
		return fail("A time sync daemon is running but the clock is not synchronized.", ev...)
	case synced == "yes":
		return pass("Clock is synchronized. Confirm every node uses the same time sources.", ev...)
	}
	return warn("A time sync daemon is running; synchronization status could not be confirmed.", ev...)
}

// 2.1
func checkUmask(_ context.Context, env *Env, _ *bench.Check) Outcome {
	var ev, bad []string
	unknown := false
	for _, s := range servers(env.Node) {
		m := s.Process.Umask
		if m == "" {
			unknown = true
			ev = append(ev, fmt.Sprintf("yb-%s (pid %d): umask not reported by kernel", s.Kind, s.Process.PID))
			continue
		}
		ev = append(ev, fmt.Sprintf("yb-%s (pid %d) umask %s", s.Kind, s.Process.PID, m))
		v, err := strconv.ParseUint(m, 8, 32)
		if err != nil || v&0o077 != 0o077 {
			bad = append(bad, fmt.Sprintf("yb-%s umask %s", s.Kind, m))
		}
	}
	if len(bad) > 0 {
		return Outcome{State: bench.Fail, Reason: "umask is less restrictive than 077: " + strings.Join(bad, ", "), Expected: "077 or more restrictive", Evidence: ev}
	}
	if unknown {
		return warn("could not read the umask of every server process (check 'umask' as the yugabyte user)", ev...)
	}
	return Outcome{State: bench.Pass, Reason: "Server processes run with umask 077 or stricter.", Expected: "077 or more restrictive", Evidence: ev}
}

// 4.1
func checkSudo(_ context.Context, env *Env, _ *bench.Check) Outcome {
	if _, err := os.Stat(env.Node.Host.Path("/etc/sudoers")); errors.Is(err, fs.ErrNotExist) {
		return info("sudo is not installed on this host; review how administrators reach the database OS account (su, SSH keys).")
	}
	rules, err := env.Node.Host.SudoRules()
	ybUser := env.Policy.String("yb_os_user")
	var relevant []string
	for _, r := range rules {
		l := r.Line
		if strings.Contains(l, ybUser) || strings.Contains(l, "ALL") {
			relevant = append(relevant, fmt.Sprintf("%s: %s", r.File, l))
		}
	}
	if err != nil && len(rules) == 0 {
		return warn("could not read sudoers (run yuga-bench as root): "+err.Error(), relevant...)
	}
	mentions := false
	for _, r := range relevant {
		if strings.Contains(r, ybUser) {
			mentions = true
		}
	}
	if !mentions {
		return warn(fmt.Sprintf("No sudoers rule controls escalation to the %q account; review who can administer the database.", ybUser), capList(relevant, 30)...)
	}
	return info("Review that only authorized administrators can become the database OS user.", capList(relevant, 30)...)
}
