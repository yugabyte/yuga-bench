package collect

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func writeProc(t *testing.T, root, p, c string) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(c), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestListeners(t *testing.T) {
	root := t.TempDir()
	h := Host{Root: root}
	if _, err := h.Listeners(7); err == nil {
		t.Error("no /proc/7/net: want an error")
	}
	writeProc(t, root, "/proc/7/net/tcp", `  sl  local_address rem_address   st tx_queue
   0: 0500000A:2EE0 00000000:0000 0A 00000000:00000000
   1: 0100007F:32C8 00000000:0000 0A 00000000:00000000
   2: 0500000A:32C8 0600000A:D431 01 00000000:00000000
   3: nonsense 00000000:0000 0A
`)
	writeProc(t, root, "/proc/7/net/tcp6", `  sl  local_address                         remote_address                        st
   0: 00000000000000000000000000000000:3C49 00000000000000000000000000000000:0000 0A
   1: 00000000000000000000000001000000:2EE0 00000000000000000000000000000000:0000 0A
`)
	got, err := h.Listeners(7)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"12000": {"10.0.0.5", "::1"},
		"13000": {"127.0.0.1"},
		"15433": {"::"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("listeners = %v, want %v", got, want)
	}
}

func TestCoreLimit(t *testing.T) {
	root := t.TempDir()
	h := Host{Root: root}
	if _, err := h.CoreLimit(7); err == nil {
		t.Error("no limits file: want an error")
	}
	writeProc(t, root, "/proc/7/limits", "Limit                     Soft Limit           Hard Limit           Units     \n"+
		"Max core file size        unlimited            unlimited            bytes     \n")
	if got, err := h.CoreLimit(7); err != nil || got != "unlimited" {
		t.Errorf("core limit = %q, %v", got, err)
	}
	writeProc(t, root, "/proc/8/limits", "Max cpu time              unlimited            unlimited            seconds   \n")
	if _, err := h.CoreLimit(8); err == nil {
		t.Error("no core line: want an error")
	}
}

func TestProcessesNamed(t *testing.T) {
	root := t.TempDir()
	writeProc(t, root, "/proc/30/cmdline", "/opt/yb/bin/yugabyted-ui\x00-secure=true\x00")
	writeProc(t, root, "/proc/31/cmdline", "/opt/yb/bin/yb-tserver\x00")
	writeProc(t, root, "/proc/self/cmdline", "/opt/yb/bin/yugabyted-ui\x00")
	got := Host{Root: root}.ProcessesNamed("yugabyted-ui")
	if len(got) != 1 || got[0].PID != 30 || len(got[0].Args) != 2 {
		t.Errorf("processes = %+v", got)
	}
}
