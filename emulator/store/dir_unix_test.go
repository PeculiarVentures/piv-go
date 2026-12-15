//go:build (linux && !android) || (darwin && !ios)

package store

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func openTestDir(t *testing.T, path string) *Dir {
	t.Helper()
	d, err := OpenDir(path)
	checkError(t, err, nil)
	t.Cleanup(func() { checkError(t, d.Close(), nil) })
	return d
}

func TestDirContract(t *testing.T) {
	root := filepath.Join(t.TempDir(), "lab")
	d := openTestDir(t, root)
	checkRepository(t, d)

	ctx := context.Background()
	lease := create(t, d, "held", []byte("snapshot"))
	defer lease.Close()
	checkError(t, d.Close(), nil)
	checkError(t, d.Close(), nil)
	_, err := d.List(ctx)
	checkError(t, err, ErrClosed)
	_, err = d.Open(ctx, "held")
	checkError(t, err, ErrClosed)
	_, _, err = d.Create(ctx, "held", nil)
	checkError(t, err, ErrClosed)
	_, err = d.Delete(ctx, "held")
	checkError(t, err, ErrClosed)
	checkLoad(t, lease, 1, "snapshot")
	_, _, err = lease.Commit(1, []byte("after-close"))
	checkError(t, err, nil)

	other := openTestDir(t, root)
	checkBusy(t, other, "held")
	checkError(t, lease.Close(), nil)
	reopened, err := other.Open(ctx, "held")
	checkError(t, err, nil)
	defer reopened.Close()
	checkLoad(t, reopened, 2, "after-close")
	for path, mode := range map[string]os.FileMode{
		root: 0700, filepath.Join(root, "held.lock"): 0600, filepath.Join(root, "held.json"): 0600,
	} {
		info, err := os.Lstat(path)
		checkError(t, err, nil)
		if info.Mode().Perm() != mode {
			t.Fatalf("permissions = %o, want %o", info.Mode().Perm(), mode)
		}
	}
}

func TestDirLockAndCrashRecovery(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		stage        string
		wantRevision uint64
		wantState    string
	}{
		{"before-rename", 1, "old"},
		{"after-rename", 2, "new"},
		{"confirmed", 2, "new"},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "lab")
			first := openTestDir(t, root)
			other := openTestDir(t, root)
			lease := create(t, first, "target", []byte("old"))
			checkBusy(t, other, "target")
			checkError(t, lease.Close(), nil)

			stop := startStoreCrashTest(t, root, tc.stage)
			defer stop()
			checkBusy(t, other, "target")
			unrelated := create(t, other, "different", nil)
			checkError(t, unrelated.Close(), nil)
			ids, err := first.List(ctx)
			checkError(t, err, nil)
			if !slices.Equal(ids, []string{"different", "target"}) {
				t.Fatalf("List during publication = %v", ids)
			}
			if tc.stage == "before-rename" {
				matches, err := filepath.Glob(filepath.Join(root, ".target.*.tmp"))
				checkError(t, err, nil)
				if len(matches) != 1 {
					t.Fatalf("active publisher's temporary snapshots = %q, want one", matches)
				}
			}
			stop()

			reopened, err := other.Open(ctx, "target")
			checkError(t, err, nil)
			checkLoad(t, reopened, tc.wantRevision, tc.wantState)
			checkError(t, reopened.Close(), nil)
			matches, err := filepath.Glob(filepath.Join(root, ".target.*.tmp"))
			checkError(t, err, nil)
			if len(matches) != 0 {
				t.Fatalf("abandoned temporary snapshots after reopen = %q", matches)
			}
			ids, err = first.List(ctx)
			checkError(t, err, nil)
			if !slices.Equal(ids, []string{"different", "target"}) {
				t.Fatalf("List after interruption = %v", ids)
			}
		})
	}
}

func TestDirCleanupTouchesOnlyOwnedSnapshotTempsForTheLeasedID(t *testing.T) {
	const suffix = ".AAAAAAAAAAAAAAAAAAAAAAAAAA.tmp"
	root := filepath.Join(t.TempDir(), "lab")
	d := openTestDir(t, root)
	lease := create(t, d, "target", []byte("active"))
	checkError(t, lease.Close(), nil)
	const stale = ".target" + suffix
	for _, file := range []string{stale, ".target-other" + suffix, ".target.other.tmp", ".target.AAAAAAAAAAAAAAAAAAAAAAAAAB.tmp"} {
		checkError(t, os.WriteFile(filepath.Join(root, file), []byte("temp"), 0600), nil)
	}
	linkName := ".target.BAAAAAAAAAAAAAAAAAAAAAAAAA.tmp"
	checkError(t, os.Symlink("target.json", filepath.Join(root, linkName)), nil)
	foreignMode := ".target.CAAAAAAAAAAAAAAAAAAAAAAAAA.tmp"
	checkError(t, os.WriteFile(filepath.Join(root, foreignMode), []byte("temp"), 0644), nil)
	checkError(t, os.Chmod(filepath.Join(root, foreignMode), 0644), nil)
	lease, err := d.Open(context.Background(), "target")
	checkError(t, err, nil)
	checkError(t, lease.Close(), nil)
	for _, file := range []string{stale, ".target.AAAAAAAAAAAAAAAAAAAAAAAAAB.tmp"} {
		if _, err := os.Lstat(filepath.Join(root, file)); !os.IsNotExist(err) {
			t.Fatalf("abandoned snapshot %q remained: %v", file, err)
		}
	}
	for _, file := range []string{".target-other" + suffix, ".target.other.tmp", "target.lock", "target.json", linkName, foreignMode} {
		_, err := os.Lstat(filepath.Join(root, file))
		checkError(t, err, nil)
	}
}

func checkBusy(t *testing.T, repo Repository, id string) {
	t.Helper()
	ctx := context.Background()
	_, err := repo.Open(ctx, id)
	checkError(t, err, ErrBusy)
	_, _, err = repo.Create(ctx, id, nil)
	checkError(t, err, ErrBusy)
	_, err = repo.Delete(ctx, id)
	checkError(t, err, ErrBusy)
}

func startStoreCrashTest(t *testing.T, root, stage string) func() {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStoreCrashChild$")
	cmd.Env = append(os.Environ(), "PIV_STORE_CRASH_ROOT="+root, "PIV_STORE_CRASH_STAGE="+stage)
	reader, err := cmd.StdoutPipe()
	checkError(t, err, nil)
	input, err := cmd.StdinPipe()
	checkError(t, err, nil)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	checkError(t, cmd.Start(), nil)
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			_ = input.Close()
			cancel()
		}
	}
	t.Cleanup(stop)
	line, err := bufio.NewReader(reader).ReadString('\n')
	if err != nil || line != "ready\n" {
		stop()
		t.Fatalf("crash test child did not reach %s: %v, %s%s", stage, err, line, stderr.String())
	}
	return stop
}

func TestStoreCrashChild(t *testing.T) {
	root := os.Getenv("PIV_STORE_CRASH_ROOT")
	if root == "" {
		t.Skip("subprocess entry point")
	}
	stage := os.Getenv("PIV_STORE_CRASH_STAGE")
	d := openTestDir(t, root)
	lease, err := d.Open(context.Background(), "target")
	checkError(t, err, nil)
	defer lease.Close()
	waitForKill := func() {
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		t.Fatal("crash test child was not killed")
	}
	if stage != "confirmed" {
		rename := d.ops.rename
		d.ops.rename = func(a, b string) error {
			if stage == "before-rename" {
				waitForKill()
			}
			if err := rename(a, b); err != nil {
				return err
			}
			waitForKill()
			return nil
		}
	}
	revision, status, err := lease.Commit(1, []byte("new"))
	checkError(t, err, nil)
	if revision != 2 || status.DurabilityDegraded {
		t.Fatal("child did not confirm revision 2")
	}
	waitForKill()
}

func TestDirRejectsUnsafeStorage(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "lab")
	d := openTestDir(t, root)
	checkError(t, os.Chmod(root, 0750), nil)
	_, err := OpenDir(root)
	checkError(t, err, ErrUnsafeStorage)
	checkError(t, os.Chmod(root, 0700), nil)
	symlink := filepath.Join(parent, "link")
	checkError(t, os.Symlink(root, symlink), nil)
	_, err = OpenDir(symlink)
	checkError(t, err, ErrUnsafeStorage)

	ctx := context.Background()
	for id, filename := range map[string]string{"bad-snapshot": "bad-snapshot.json", "bad-lock": "bad-lock.lock"} {
		t.Run(filename, func(t *testing.T) {
			outside := filepath.Join(parent, "outside")
			checkError(t, os.WriteFile(outside, []byte("outside"), 0600), nil)
			path := filepath.Join(root, filename)
			checkError(t, os.Symlink(outside, path), nil)
			_, err := d.Open(ctx, id)
			checkError(t, err, ErrUnsafeStorage)
			_, _, err = d.Create(ctx, id, nil)
			checkError(t, err, ErrUnsafeStorage)
			_, err = d.Delete(ctx, id)
			checkError(t, err, ErrUnsafeStorage)
			checkError(t, os.Remove(path), nil)

			checkError(t, os.WriteFile(path, []byte("private"), 0600), nil)
			checkError(t, os.Chmod(path, 0640), nil)
			_, err = d.Open(ctx, id)
			checkError(t, err, ErrUnsafeStorage)
			checkError(t, os.Remove(path), nil)
			outsideBytes, err := os.ReadFile(outside)
			checkError(t, err, nil)
			if string(outsideBytes) != "outside" {
				t.Fatal("out-of-root target was modified")
			}
		})
	}
	t.Run("foreign owner", func(t *testing.T) {
		foreign := filepath.Join(parent, "foreign")
		checkError(t, os.Mkdir(foreign, 0700), nil)
		if err := os.Chown(foreign, os.Geteuid()+1, -1); err != nil {
			t.Skip("changing file ownership requires elevated privileges")
		}
		defer os.Chown(foreign, os.Geteuid(), -1)
		_, err := OpenDir(foreign)
		checkError(t, err, ErrUnsafeStorage)
	})
}

func TestDirRejectsDamagedRecords(t *testing.T) {
	ctx := context.Background()
	d := openTestDir(t, filepath.Join(t.TempDir(), "lab"))
	marshal := func(r *record) []byte {
		data, err := json.Marshal(r)
		checkError(t, err, nil)
		return data
	}
	good := newRecord("target", 1, []byte("synthetic"))
	checksum := *good
	checksum.Checksum = "invalid"
	version := *good
	version.Version++
	encoded := marshal(good)
	for _, tc := range []struct {
		name  string
		value []byte
		want  error
	}{
		{"checksum", marshal(&checksum), ErrCorrupt},
		{"version", marshal(&version), ErrUnsupportedVersion},
		{"zero-version", []byte("{\"version\":0}"), ErrUnsupportedVersion},
		{"id", marshal(newRecord("other", 1, nil)), ErrCorrupt},
		{"zero-revision", marshal(newRecord("target", 0, nil)), ErrCorrupt},
		{"json", []byte("{{"), ErrCorrupt},
		{"large-state", marshal(newRecord("target", 1, make([]byte, MaxStateBytes+1))), ErrCorrupt},
		{"large-envelope", make([]byte, maxRecordBytes+1), ErrCorrupt},
		{"duplicate-field", append(encoded[:len(encoded)-1], []byte(",\"revision\":1}")...), ErrCorrupt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(d.root.Name(), "target.json")
			checkError(t, os.WriteFile(path, tc.value, 0600), nil)
			_, err := d.Open(ctx, "target")
			checkError(t, err, tc.want)
			_, err = d.Delete(ctx, "target")
			checkError(t, err, tc.want)
			_, _, err = d.Create(ctx, "target", nil)
			checkError(t, err, ErrExists)
			after, err := os.ReadFile(path)
			checkError(t, err, nil)
			if !bytes.Equal(after, tc.value) {
				t.Fatal("invalid snapshot was modified")
			}
		})
	}
	overflow := filepath.Join(d.root.Name(), "overflow.json")
	checkError(t, os.WriteFile(overflow, marshal(newRecord("overflow", math.MaxUint64, nil)), 0600), nil)
	lease, err := d.Open(ctx, "overflow")
	checkError(t, err, nil)
	defer lease.Close()
	_, _, err = lease.Commit(math.MaxUint64, nil)
	checkError(t, err, ErrConflict)
	checkLoad(t, lease, math.MaxUint64, "")
}

func TestDirPublicationFailures(t *testing.T) {
	ctx := context.Background()
	injected := errors.New("injected I/O error")
	for _, action := range []string{"write", "short-write", "sync", "close", "rename"} {
		t.Run(action, func(t *testing.T) {
			d := openTestDir(t, filepath.Join(t.TempDir(), "lab"))
			lease := create(t, d, "target", []byte("original"))
			defer lease.Close()
			ops := d.ops
			want := injected
			switch action {
			case "write":
				d.ops.write = func(*os.File, []byte) (int, error) { return 0, injected }
			case "short-write":
				d.ops.write = func(*os.File, []byte) (int, error) { return 1, nil }
				want = io.ErrShortWrite
			case "sync":
				d.ops.syncFile = func(*os.File) error { return injected }
			case "close":
				d.ops.close = func(f *os.File) error {
					return errors.Join(f.Close(), injected)
				}
			case "rename":
				d.ops.rename = func(string, string) error { return injected }
			}
			_, _, err := lease.Commit(1, []byte("failed"))
			checkError(t, err, want)
			checkLoad(t, lease, 1, "original")
			_, _, err = d.Create(ctx, "failed", nil)
			checkError(t, err, want)
			_, err = d.Open(ctx, "failed")
			checkError(t, err, ErrNotFound)
			d.ops = ops
			if files, err := filepath.Glob(filepath.Join(d.root.Name(), ".*.tmp")); err != nil || len(files) != 0 {
				t.Fatalf("temporary files after failed operation = %v, %v", files, err)
			}
		})
	}

	t.Run("reconciled success with degraded durability", func(t *testing.T) {
		d := openTestDir(t, filepath.Join(t.TempDir(), "lab"))
		ops := d.ops
		d.ops.rename = func(old, new string) error { return errors.Join(ops.rename(old, new), injected) }
		d.ops.remove = func(name string) error { return errors.Join(ops.remove(name), injected) }
		d.ops.syncDir = func() error { return injected }
		lease, status, err := d.Create(ctx, "target", []byte("created"))
		checkError(t, err, nil)
		defer lease.Close()
		if !status.DurabilityDegraded {
			t.Fatal("Create omitted degraded durability")
		}
		revision, status, err := lease.Commit(1, []byte("changed"))
		checkError(t, err, nil)
		if revision != 2 || !status.DurabilityDegraded {
			t.Fatal("Commit omitted revision or degraded durability")
		}
		checkLoad(t, lease, 2, "changed")
		checkError(t, lease.Close(), nil)
		d.ops.remove = func(string) error { return injected }
		_, err = d.Delete(ctx, "target")
		checkError(t, err, injected)
		d.ops.remove = func(name string) error { return errors.Join(ops.remove(name), injected) }
		status, err = d.Delete(ctx, "target")
		checkError(t, err, nil)
		if !status.DurabilityDegraded {
			t.Fatal("Delete omitted degraded durability")
		}
		_, err = d.Open(ctx, "target")
		checkError(t, err, ErrNotFound)
	})

	t.Run("cancel before rename", func(t *testing.T) {
		d := openTestDir(t, filepath.Join(t.TempDir(), "lab"))
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		syncFile := d.ops.syncFile
		d.ops.syncFile = func(file *os.File) error {
			cancel()
			return syncFile(file)
		}
		_, _, err := d.Create(ctx, "cancelled", nil)
		checkError(t, err, context.Canceled)
		_, err = d.Open(context.Background(), "cancelled")
		checkError(t, err, ErrNotFound)
	})
}

func TestDirUnknownCommitRequiresOpen(t *testing.T) {
	ctx := context.Background()
	for _, apply := range []bool{false, true} {
		t.Run(fmt.Sprintf("applied=%t", apply), func(t *testing.T) {
			d := openTestDir(t, filepath.Join(t.TempDir(), "lab"))
			lease := create(t, d, "target", []byte("old"))
			defer lease.Close()
			rename := d.ops.rename
			d.ops.rename = func(old, new string) error {
				if apply {
					if err := rename(old, new); err != nil {
						return err
					}
				}
				checkError(t, rename(new, ".unavailable"), nil)
				return errors.New("injected uncertainty")
			}
			_, _, err := lease.Commit(1, []byte("new"))
			checkError(t, err, ErrCommitUnknown)
			checkError(t, rename(".unavailable", "target.json"), nil)
			_, _, err = lease.Commit(1, []byte("cannot write"))
			checkError(t, err, ErrCommitUnknown)
			_, _, err = lease.Load()
			checkError(t, err, ErrCommitUnknown)
			checkBusy(t, d, "target")
			checkError(t, lease.Close(), nil)
			lease, err = d.Open(ctx, "target")
			checkError(t, err, nil)
			defer lease.Close()
			if apply {
				checkLoad(t, lease, 2, "new")
			} else {
				checkLoad(t, lease, 1, "old")
			}
		})
	}
}

func TestDirUnknownCreateAndDeleteReleaseLock(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join(t.TempDir(), "lab")
	d := openTestDir(t, root)
	other := openTestDir(t, root)
	unavailable := errors.New("injected uncertainty")

	rename := d.ops.rename
	d.ops.rename = func(old, new string) error {
		checkError(t, rename(old, new), nil)
		checkError(t, d.root.Chmod(new, 0640), nil)
		return unavailable
	}
	lease, _, err := d.Create(ctx, "target", []byte("created"))
	checkError(t, err, ErrCommitUnknown)
	if lease != nil {
		t.Fatal("Create returned a lease with unknown publication")
	}
	checkError(t, d.root.Chmod("target.json", 0600), nil)
	lease, err = other.Open(ctx, "target")
	checkError(t, err, nil)
	checkLoad(t, lease, 1, "created")
	checkError(t, lease.Close(), nil)

	d.ops.remove = func(name string) error {
		checkError(t, d.root.Chmod(name, 0640), nil)
		return unavailable
	}
	_, err = d.Delete(ctx, "target")
	checkError(t, err, ErrCommitUnknown)
	checkError(t, d.root.Chmod("target.json", 0600), nil)
	lease, err = other.Open(ctx, "target")
	checkError(t, err, nil)
	defer lease.Close()
	checkLoad(t, lease, 1, "created")
}
