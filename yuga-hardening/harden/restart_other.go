//go:build !linux

package harden

import (
	"context"
	"errors"
	"io/fs"
)

func ownedBy(fs.FileInfo, int) bool { return false }

func stepRestartYugabyted(context.Context, *Env) error {
	return errors.New("restarting yugabyted is only supported on Linux")
}
