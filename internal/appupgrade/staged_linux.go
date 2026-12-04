package appupgrade

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"syscall"
)

const stagedSuffix = ".next"

// StagedPath returns where an operator can place an update for this controller.
func StagedPath() (string, error) {
	path, err := os.Readlink(runningExecutable)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(path) {
		return "", errors.New("running executable has no absolute path")
	}
	return path + stagedSuffix, nil
}

// Staged checks the local update file and reports its path and SHA-256 without
// changing the running program or the update file.
func (i *Installer) Staged() (path, checksum string, err error) {
	name := i.name + stagedSuffix
	path = filepath.Join(i.directory, name)
	root, directory, err := i.openDirectory()
	if err != nil {
		return path, "", err
	}
	defer root.Close()
	defer directory.Close()
	staged, info, err := openStaged(root, directory, name)
	if err != nil {
		return path, "", err
	}
	defer staged.Close()
	format, err := readExecutableFormat(staged)
	if err != nil {
		return path, "", err
	}
	if format != i.format {
		return path, "", errors.New("staged executable does not match the running application and platform")
	}
	hash := sha256.New()
	if n, err := io.Copy(hash, io.LimitReader(staged, info.Size()+1)); err != nil {
		return path, "", err
	} else if n != info.Size() {
		return path, "", errors.New("staged executable changed while hashing")
	}
	return path, hex.EncodeToString(hash.Sum(nil)), nil
}

// InstallStaged applies exactly the local binary the administrator reviewed.
func (i *Installer) InstallStaged(ctx context.Context, checksum string) error {
	digest, err := hex.DecodeString(checksum)
	if err != nil || len(digest) != sha256.Size {
		return errors.New("invalid staged update SHA-256")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	root, directory, err := i.openDirectory()
	if err != nil {
		return err
	}
	defer root.Close()
	defer directory.Close()
	if err := lockDirectory(directory); err != nil {
		return err
	}
	name := i.name + stagedSuffix
	staged, info, err := openStaged(root, directory, name)
	if err != nil {
		return err
	}
	defer staged.Close()
	if err := i.install(ctx, root, directory, staged, info.Size(), digest); err != nil {
		return err
	}
	if current, err := root.Lstat(name); err == nil && os.SameFile(current, info) &&
		current.Size() == info.Size() && current.ModTime().Equal(info.ModTime()) {
		if err := root.Remove(name); err != nil {
			log.Printf("homeguard upgrade: remove consumed staging file: %v", err)
		} else if err := directory.Sync(); err != nil {
			log.Printf("homeguard upgrade: sync directory after staging cleanup: %v", err)
		}
	}
	return nil
}

func openStaged(root *os.Root, directory *os.File, name string) (*os.File, fs.FileInfo, error) {
	before, err := root.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > MaxBinarySize {
		return nil, nil, errors.New("staged update must be a regular file within the supported size limit")
	}
	fd, err := syscall.Openat(int(directory.Fd()), name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	staged := os.NewFile(uintptr(fd), name)
	info, err := staged.Stat()
	if err != nil || !os.SameFile(info, before) || info.Size() != before.Size() {
		staged.Close()
		return nil, nil, errors.New("staged executable changed while opening")
	}
	return staged, info, nil
}
