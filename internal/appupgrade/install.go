// Package appupgrade installs a verified HomeGuard binary on the local node.
package appupgrade

import (
	"errors"
	"io/fs"
)

// MaxBinarySize bounds the download and staging space used by one upgrade.
const MaxBinarySize = 128 << 20

var errUnsupported = errors.New("automatic binary replacement is only supported on Linux")

var (
	errCapabilities   = errors.New("cannot replace an executable with file capabilities")
	errDirectoryOwner = errors.New("executable directory must be owned by the service user and writable only by its owner")
	errBinaryOwner    = errors.New("running executable must be a regular file owned by the service user without setuid or setgid")
	errReadOnly       = errors.New("executable directory is not writable")
)

// Issue exposes only a bounded diagnostic. The full installer error can
// contain local paths and belongs in the gateway's own log.
func Issue(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, errUnsupported):
		return "unsupported"
	case errors.Is(err, errCapabilities):
		return "capabilities"
	case errors.Is(err, errReadOnly):
		return "readonly"
	case errors.Is(err, fs.ErrPermission), errors.Is(err, errDirectoryOwner), errors.Is(err, errBinaryOwner):
		return "permissions"
	default:
		return "installer"
	}
}
