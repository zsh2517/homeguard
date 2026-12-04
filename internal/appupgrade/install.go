// Package appupgrade installs a verified HomeGuard binary on the local node.
package appupgrade

import "errors"

// MaxBinarySize bounds the download and staging space used by one upgrade.
const MaxBinarySize = 128 << 20

var errUnsupported = errors.New("automatic binary replacement is only supported on Linux")
