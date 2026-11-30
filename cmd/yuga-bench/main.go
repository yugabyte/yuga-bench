// Command yuga-bench checks a YugabyteDB node against the CIS YugabyteDB
// Benchmark.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/yugabyte/yuga-bench/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err := cli.NewRoot().ExecuteContext(ctx)
	if err == nil {
		return
	}
	var ee cli.ExitError
	if errors.As(err, &ee) {
		os.Exit(ee.Code)
	}
	fmt.Fprintln(os.Stderr, "yuga-bench:", err)
	os.Exit(1)
}
