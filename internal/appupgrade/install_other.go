//go:build !linux

package appupgrade

import (
	"context"
	"io"
)

type Installer struct{}

func NewInstaller() (*Installer, error) {
	return nil, errUnsupported
}

func (*Installer) Install(context.Context, io.Reader, int64, string) error {
	return errUnsupported
}

func StagedPath() (string, error) { return "", errUnsupported }

func (*Installer) Staged() (string, string, error) { return "", "", errUnsupported }

func (*Installer) InstallStaged(context.Context, string) error { return errUnsupported }
