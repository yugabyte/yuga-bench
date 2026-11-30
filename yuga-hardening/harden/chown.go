package harden

import (
	"fmt"
	"io/fs"
	"os"
)

// chownTree gives dir and everything below it to uid:gid. It runs as root on
// trees that the OS user may already write to (a re-run, or <tmp_dir>/.yb.*
// in a world-writable /tmp), so it must not be redirected by symlinks, not
// even ones swapped in while it walks: a plain WalkDir+Lchown would follow a
// directory replaced by a symlink to /etc. Every operation therefore goes
// through an os.Root opened on dir, which refuses paths that leave it, and
// dir itself must be the directory that was lstat'ed. Entries for which keep
// returns true are left alone. It returns how many entries it changed.
func chownTree(dir string, uid, gid int, keep func(fs.FileInfo) bool) (int, error) {
	before, err := os.Lstat(dir)
	if err != nil {
		return 0, err
	}
	if !before.IsDir() {
		return 0, fmt.Errorf("%s is not a directory", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	if st, err := root.Stat("."); err != nil || !os.SameFile(before, st) {
		return 0, fmt.Errorf("%s was replaced while being opened", dir)
	}
	n := 0
	err = fs.WalkDir(root.FS(), ".", func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if keep != nil {
			if st, err := root.Lstat(p); err == nil && keep(st) {
				return nil
			}
		}
		if err := root.Lchown(p, uid, gid); err != nil {
			return err
		}
		n++
		return nil
	})
	return n, err
}
