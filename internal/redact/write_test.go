package redact

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "capture.har")
	if err := os.WriteFile(in, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(dir, "link.har")
	// Windows allows symlinks only with Developer Mode or admin rights; where
	// that is missing, the symlink case is skipped and the hard-link case
	// still covers "a second name for the input".
	haveSymlink := os.Symlink(in, symlink) == nil
	hardlink := filepath.Join(dir, "hard.har")
	if err := os.Link(in, hardlink); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(dir, "existing.har")
	if err := os.WriteFile(existing, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		out     string
		force   bool
		wantErr string
	}{
		{"new file", filepath.Join(dir, "new.har"), false, ""},
		{"input itself", in, true, "is the input file"},
		{"symlink to input", symlink, true, "is the input file"},
		{"hard link to input", hardlink, true, "is the input file"},
		{"existing without --force", existing, false, "--force"},
		{"existing with --force", existing, true, ""},
		{"directory", dir, true, "is a directory"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.out == symlink && !haveSymlink {
				t.Skip("cannot create symlinks here")
			}
			err := WriteFile(tt.out, in, []byte("redacted"), tt.force)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, _ := os.ReadFile(tt.out)
			if string(got) != "redacted" {
				t.Errorf("content = %q", got)
			}
			checkOwnerOnly(t, tt.out)
		})
	}

	if got, _ := os.ReadFile(in); string(got) != "original" {
		t.Errorf("input changed to %q", got)
	}
	if err := WriteFile(existing, in, nil, false); !errors.Is(err, ErrOutputExists) {
		t.Errorf("error = %v, want ErrOutputExists", err)
	}
	// No temporary files are left behind, whatever happened above.
	matches, _ := filepath.Glob(filepath.Join(dir, ".ssotrace-*"))
	if len(matches) != 0 {
		t.Errorf("temporary files left behind: %v", matches)
	}
}

// TestWriteFileFailureLeavesNothing: when the directory cannot be written,
// there is no output and no temporary file.
func TestWriteFileFailureLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "capture.har")
	if err := os.WriteFile(in, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "missing-subdir", "out.har")
	if err := WriteFile(out, in, []byte("y"), false); err == nil {
		t.Fatal("write into a missing directory succeeded")
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("output exists after a failed write")
	}
}

// checkOwnerOnly asserts 0600 permissions where that concept exists. On
// Windows, Go reports only a read-only bit; access there is governed by
// the folder's access-control list, which the file inherits.
func checkOwnerOnly(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("permissions = %o, want 600", perm)
	}
}

func TestOutputName(t *testing.T) {
	tests := []struct{ in, want string }{
		{"login.har", "login.redacted.har"},
		{"LOGIN.HAR", "LOGIN.redacted.har"},
		{filepath.Join("captures", "login.har"), filepath.Join("captures", "login.redacted.har")},
		{"my.login.har", "my.login.redacted.har"},
		{"login.json", "login.json.redacted.har"},
		{"login", "login.redacted.har"},
		{"login.redacted.har", "login.redacted.redacted.har"}, // never the input's own name
	}
	for _, tt := range tests {
		if got := OutputName(tt.in); got != tt.want {
			t.Errorf("OutputName(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// TestPlaceNeverReplacesWithoutForce covers the step WriteFile's own
// "does it exist?" check cannot: a file that appears at the output path
// after that check. Without --force it must survive untouched.
func TestPlaceNeverReplacesWithoutForce(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	read := func(p string) string {
		b, err := os.ReadFile(p) //nolint:gosec // a test file in t.TempDir
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	out := write("out.har", "someone else's file")
	tmp := write(".tmp1", "redacted")
	if err := place(tmp, out, false); !errors.Is(err, ErrOutputExists) {
		t.Fatalf("place over an existing file: err = %v, want ErrOutputExists", err)
	}
	if got := read(out); got != "someone else's file" {
		t.Errorf("existing file was replaced: %q", got)
	}

	if err := place(tmp, out, true); err != nil {
		t.Fatalf("place with force: %v", err)
	}
	if got := read(out); got != "redacted" {
		t.Errorf("with force, out = %q, want the new content", got)
	}

	fresh := filepath.Join(dir, "fresh.har")
	tmp2 := write(".tmp2", "redacted")
	if err := place(tmp2, fresh, false); err != nil {
		t.Fatalf("place to a new name: %v", err)
	}
	if got := read(fresh); got != "redacted" {
		t.Errorf("new file = %q", got)
	}
	if _, err := os.Stat(tmp2); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("temporary file left behind: %v", err)
	}
}
