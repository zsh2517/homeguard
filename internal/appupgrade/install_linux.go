package appupgrade

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"syscall"
)

const runningExecutable = "/proc/self/exe"

type Installer struct {
	directory string
	name      string
	current   fs.FileInfo
	parent    fs.FileInfo
	format    executableFormat
}

// NewInstaller checks that the process is running from a normal executable in
// a writable, service-owned directory. This check does not modify the disk.
func NewInstaller() (*Installer, error) {
	path, err := os.Readlink(runningExecutable)
	if err != nil {
		return nil, err
	}
	current, err := os.Open(runningExecutable)
	if err != nil {
		return nil, err
	}
	defer current.Close()
	if _, err := syscall.Getxattr(runningExecutable, "security.capability", nil); err == nil {
		return nil, errors.New("cannot replace an executable with file capabilities")
	} else if !errors.Is(err, syscall.ENODATA) && !errors.Is(err, syscall.ENOTSUP) {
		return nil, fmt.Errorf("check executable capabilities: %w", err)
	}
	return newInstaller(path, current)
}

func newInstaller(path string, current *os.File) (*Installer, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("running executable has no absolute path")
	}
	directory := filepath.Dir(path)
	parent, err := os.Lstat(directory)
	if err != nil {
		return nil, err
	}
	uid := uint32(os.Geteuid())
	if !parent.IsDir() || parent.Sys().(*syscall.Stat_t).Uid != uid || parent.Mode().Perm()&0022 != 0 {
		return nil, errors.New("executable directory must be owned by the service user and writable only by its owner")
	}
	// An ordinary systemd service has the same real and effective UID.
	if err := syscall.Access(directory, 3); err != nil { // W_OK | X_OK
		return nil, fmt.Errorf("executable directory is not writable: %w", err)
	}
	file, err := current.Stat()
	if err != nil {
		return nil, err
	}
	pathFile, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !safeExecutable(pathFile) || !os.SameFile(pathFile, file) || file.Sys().(*syscall.Stat_t).Uid != uid {
		return nil, errors.New("running executable must be a regular file owned by the service user without setuid or setgid")
	}
	format, err := readExecutableFormat(current)
	if err != nil {
		return nil, err
	}
	return &Installer{directory: directory, name: filepath.Base(path), current: file, parent: parent, format: format}, nil
}

func safeExecutable(file fs.FileInfo) bool {
	mode := file.Mode()
	return mode.IsRegular() && mode.Perm()&0100 != 0 && mode&os.ModeSetuid == 0 && mode&os.ModeSetgid == 0 && mode.Perm()&0022 == 0
}

type executableFormat struct {
	machine elf.Machine
	class   elf.Class
	data    elf.Data
	app     string
	goos    string
	goarch  string
}

func readExecutableFormat(file *os.File) (executableFormat, error) {
	binary, err := elf.NewFile(file)
	if err != nil {
		return executableFormat{}, fmt.Errorf("read ELF executable: %w", err)
	}
	if (binary.Type != elf.ET_EXEC && binary.Type != elf.ET_DYN) || binary.Entry == 0 {
		return executableFormat{}, errors.New("not an ELF executable")
	}
	info, err := buildinfo.Read(file)
	if err != nil {
		return executableFormat{}, fmt.Errorf("read Go build information: %w", err)
	}
	format := executableFormat{machine: binary.Machine, class: binary.Class, data: binary.Data, app: info.Path}
	for _, setting := range info.Settings {
		switch setting.Key {
		case "GOOS":
			format.goos = setting.Value
		case "GOARCH":
			format.goarch = setting.Value
		}
	}
	return format, nil
}

// Install stages the controller's binary beside the running file and checks it
// before replacing the executable. It keeps the preceding file at .previous.
func (i *Installer) Install(ctx context.Context, source io.Reader, size int64, checksum string) error {
	digest, err := hex.DecodeString(checksum)
	if err != nil || len(digest) != sha256.Size || size < 1 || size > MaxBinarySize {
		return errors.New("invalid update size or SHA-256")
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
	return i.install(ctx, root, directory, source, size, digest)
}

func (i *Installer) install(ctx context.Context, root *os.Root, directory *os.File, source io.Reader, size int64, digest []byte) error {
	if err := i.checkCurrent(root); err != nil {
		return err
	}
	var random [16]byte
	rand.Read(random[:])
	stagedName := ".homeguard-update-" + hex.EncodeToString(random[:])
	staged, err := root.OpenFile(stagedName, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(stagedName)
	defer staged.Close()
	if err := i.stage(ctx, staged, source, size, digest); err != nil {
		return err
	}
	if err := staged.Close(); err != nil {
		return err
	}
	if err := i.checkCurrent(root); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	backup := i.name + ".previous"
	if existing, err := root.Lstat(backup); err == nil && !existing.Mode().IsRegular() {
		return errors.New("previous executable path is not a regular file")
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	backupTemp := stagedName + ".previous"
	if err := root.Link(i.name, backupTemp); err != nil {
		return err
	}
	defer root.Remove(backupTemp)
	if err := root.Rename(backupTemp, backup); err != nil {
		return err
	}
	if err := directory.Sync(); err != nil {
		return err
	}
	if err := root.Rename(stagedName, i.name); err != nil {
		return err
	}
	if err := directory.Sync(); err != nil {
		// The replacement has already committed. Let the service restart, and
		// report that the directory could not be flushed for crash durability.
		log.Printf("homeguard upgrade: sync executable directory after replacement: %v", err)
	}
	return nil
}

func (i *Installer) openDirectory() (*os.Root, *os.File, error) {
	root, err := os.OpenRoot(i.directory)
	if err != nil {
		return nil, nil, err
	}
	directory, err := root.Open(".")
	if err != nil {
		root.Close()
		return nil, nil, err
	}
	parent, statErr := directory.Stat()
	if statErr == nil && os.SameFile(parent, i.parent) && parent.Mode() == i.parent.Mode() &&
		parent.Sys().(*syscall.Stat_t).Uid == i.parent.Sys().(*syscall.Stat_t).Uid {
		return root, directory, nil
	}
	directory.Close()
	root.Close()
	return nil, nil, errors.New("executable directory has changed")
}

func lockDirectory(directory *os.File) error {
	if err := syscall.Flock(int(directory.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("lock executable directory: %w", err)
	}
	return nil
}

func (i *Installer) checkCurrent(root *os.Root) error {
	current, err := root.Lstat(i.name)
	if err != nil {
		return err
	}
	installed := current.Sys().(*syscall.Stat_t)
	running := i.current.Sys().(*syscall.Stat_t)
	if !safeExecutable(current) || !os.SameFile(current, i.current) || current.Mode() != i.current.Mode() ||
		installed.Uid != running.Uid || installed.Gid != running.Gid {
		return errors.New("installed executable no longer matches the running file")
	}
	return nil
}

func (i *Installer) stage(ctx context.Context, file *os.File, source io.Reader, size int64, digest []byte) error {
	hash := sha256.New()
	written, err := io.Copy(io.MultiWriter(file, hash), io.LimitReader(cancelableReader{ctx, source}, size+1))
	if err != nil {
		return fmt.Errorf("read update binary: %w", err)
	}
	if written != size || !bytes.Equal(hash.Sum(nil), digest) {
		return errors.New("update size or SHA-256 does not match the controller manifest")
	}
	format, err := readExecutableFormat(file)
	if err != nil {
		return err
	}
	if format != i.format {
		return errors.New("update executable does not match the running application and platform")
	}
	if err := file.Chown(-1, int(i.current.Sys().(*syscall.Stat_t).Gid)); err != nil {
		return err
	}
	if err := file.Chmod(i.current.Mode().Perm()); err != nil {
		return err
	}
	return file.Sync()
}

type cancelableReader struct {
	ctx    context.Context
	source io.Reader
}

func (r cancelableReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.source.Read(p)
}
