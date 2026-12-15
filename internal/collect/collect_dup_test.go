package collect

import (
	"strings"
	"testing"
)

func TestDuplicateWarning(t *testing.T) {
	n := &Node{
		Master:  &Server{Kind: "master", Process: Process{PID: 19, Kind: "yb-master"}},
		TServer: &Server{Kind: "tserver", Process: Process{PID: 84, Kind: "yb-tserver"}},
	}
	if w := n.DuplicateWarning(); w != "" {
		t.Errorf("one node: unexpected warning %q", w)
	}
	n.Duplicates = []Process{{PID: 683, Kind: "yb-tserver"}}
	w := n.DuplicateWarning()
	for _, want := range []string{"yb-master pid 19", "yb-tserver pid 84", "ignoring yb-tserver pid 683"} {
		if !strings.Contains(w, want) {
			t.Errorf("warning %q lacks %q", w, want)
		}
	}
}
