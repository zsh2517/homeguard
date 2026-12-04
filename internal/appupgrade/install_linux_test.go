package appupgrade

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func fixture(t *testing.T) (*Installer, string, []byte) {
	t.Helper()
	binary, err := os.ReadFile(runningExecutable)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "homeguard")
	if err := os.WriteFile(path, binary, 0750); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	installer, err := newInstaller(path, file)
	if err != nil {
		t.Fatal(err)
	}
	return installer, path, binary
}

func digestOf(data []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func requireContents(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("unexpected contents at %s: %v", path, err)
	}
}

func TestInstallCommitsAtomicallyAndKeepsPrevious(t *testing.T) {
	installer, path, old := fixture(t)
	updated := append(bytes.Clone(old), 0)
	if err := installer.Install(t.Context(), bytes.NewReader(updated), int64(len(updated)), digestOf(updated)); err != nil {
		t.Fatal(err)
	}
	requireContents(t, path, updated)
	requireContents(t, path+".previous", old)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0750 {
		t.Fatalf("mode changed to %v", info.Mode())
	}
	if err := installer.Install(t.Context(), bytes.NewReader(updated), int64(len(updated)), digestOf(updated)); err == nil {
		t.Fatal("installer running from old binary could overwrite its replacement")
	}
}

func TestInvalidUpdatesPreserveRunningFile(t *testing.T) {
	installer, path, old := fixture(t)
	invalid := []byte("not a HomeGuard binary")
	wrongMachine := bytes.Clone(old)
	wrongMachine[18], wrongMachine[19] = 0, 0 // ELF e_machine
	for _, tc := range []struct {
		name   string
		source []byte
		length int64
		hash   string
	}{
		{"wrong digest", old, int64(len(old)), digestOf(invalid)},
		{"truncated", old[:len(old)-1], int64(len(old)), digestOf(old)},
		{"extra bytes", old, int64(len(old) - 1), digestOf(old)},
		{"non-executable", invalid, int64(len(invalid)), digestOf(invalid)},
		{"wrong platform", wrongMachine, int64(len(wrongMachine)), digestOf(wrongMachine)},
		{"over limit", invalid, MaxBinarySize + 1, digestOf(invalid)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := installer.Install(t.Context(), bytes.NewReader(tc.source), tc.length, tc.hash); err == nil {
				t.Fatal("invalid binary update succeeded")
			}
			requireContents(t, path, old)
			entries, err := os.ReadDir(filepath.Dir(path))
			if err != nil || len(entries) != 1 {
				t.Fatalf("upgrade left extra files: %v, %v", entries, err)
			}
		})
	}
	t.Run("cancellation", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		err := installer.Install(ctx, readerFunc(func([]byte) (int, error) {
			cancel()
			return 0, ctx.Err()
		}), int64(len(old)), digestOf(old))
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("interrupted install: %v", err)
		}
		requireContents(t, path, old)
	})
}

func TestInstallerRejectsSymlinksAndSpecialModes(t *testing.T) {
	installer, path, old := fixture(t)
	alternate := filepath.Join(filepath.Dir(path), "alternate")
	if err := os.Symlink(path, alternate); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(alternate)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := newInstaller(alternate, file); err == nil {
		t.Fatal("accepted a symlink replacement path")
	}
	if err := os.Symlink(path, path+".previous"); err != nil {
		t.Fatal(err)
	}
	if err := installer.Install(t.Context(), bytes.NewReader(old), int64(len(old)), digestOf(old)); err == nil {
		t.Fatal("replaced a symlink at the previous executable path")
	}
	if err := os.Chmod(path, os.ModeSetuid|0750); err != nil {
		t.Fatal(err)
	}
	if _, err := newInstaller(path, file); err == nil {
		t.Fatal("accepted a setuid executable")
	}
	requireContents(t, path, old)
}

func TestInstallerSerializesUpdates(t *testing.T) {
	installer, _, old := fixture(t)
	started, finish := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	go func() {
		result <- installer.Install(t.Context(), readerFunc(func([]byte) (int, error) {
			close(started)
			<-finish
			return 0, io.ErrUnexpectedEOF
		}), int64(len(old)), digestOf(old))
	}()
	select {
	case <-started:
	case err := <-result:
		t.Fatalf("first install stopped before staging: %v", err)
	}
	err := installer.Install(t.Context(), bytes.NewReader(old), int64(len(old)), digestOf(old))
	close(finish)
	if err == nil {
		t.Fatal("concurrent executable replacement succeeded")
	}
	if err := <-result; !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("first install returned %v", err)
	}
}

func TestInstallStagedChecksReviewedDigestAndConsumesFile(t *testing.T) {
	installer, path, old := fixture(t)
	stagePath := path + stagedSuffix
	reviewed := append(bytes.Clone(old), 1)
	replacement := append(bytes.Clone(old), 2)
	if err := os.WriteFile(stagePath, reviewed, 0640); err != nil {
		t.Fatal(err)
	}
	gotPath, checksum, err := installer.Staged()
	if err != nil || gotPath != stagePath || checksum != digestOf(reviewed) {
		t.Fatalf("staged review: %q %q %v", gotPath, checksum, err)
	}
	if err := os.WriteFile(stagePath, replacement, 0640); err != nil {
		t.Fatal(err)
	}
	if err := installer.InstallStaged(t.Context(), checksum); err == nil {
		t.Fatal("installed bytes the administrator had not reviewed")
	}
	requireContents(t, stagePath, replacement)
	requireContents(t, path, old)
	_, checksum, err = installer.Staged()
	if err != nil {
		t.Fatal(err)
	}
	if err := installer.InstallStaged(t.Context(), checksum); err != nil {
		t.Fatal(err)
	}
	requireContents(t, path, replacement)
	requireContents(t, path+".previous", old)
	if _, err := os.Lstat(stagePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging file after install: %v", err)
	}
}

func TestStagedRejectsSymlink(t *testing.T) {
	installer, path, old := fixture(t)
	if err := os.Symlink(path, path+stagedSuffix); err != nil {
		t.Fatal(err)
	}
	if _, _, err := installer.Staged(); err == nil {
		t.Fatal("staging review followed a symlink")
	}
	if err := installer.InstallStaged(t.Context(), digestOf(old)); err == nil {
		t.Fatal("staging install followed a symlink")
	}
	if target, err := os.Readlink(path + stagedSuffix); err != nil || target != path {
		t.Fatalf("invalid staging file was changed: %q %v", target, err)
	}
}

type readerFunc func([]byte) (int, error)

func (r readerFunc) Read(p []byte) (int, error) { return r(p) }
