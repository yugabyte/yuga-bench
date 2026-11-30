// Package cfg embeds the benchmark definitions shipped with yuga-bench so the
// binary is self-contained. A directory with the same layout can be passed
// with --config-dir to override or extend them without rebuilding.
package cfg

import "embed"

// FS holds config.yaml, releases.yaml and one directory per benchmark.
//
//go:embed config.yaml releases.yaml cis-*/*.yaml
var FS embed.FS
