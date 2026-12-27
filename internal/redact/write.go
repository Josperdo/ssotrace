package redact

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// ErrOutputExists means the output file exists and replacing it was not
// requested.
var ErrOutputExists = errors.New("output file already exists")

// OutputName is where redact writes when no output is named: next to the
// input, with ".redacted" before the extension (login.har becomes
// login.redacted.har). The name says what the file is, and keeping it in
// the input's folder means it ends up where the user will look for it.
func OutputName(in string) string {
	ext := filepath.Ext(in)
	if !strings.EqualFold(ext, ".har") {
		// Keep any other extension in the name, so login.json does not
		// become login.redacted.har and look like a different capture.
		return in + ".redacted.har"
	}
	return strings.TrimSuffix(in, ext) + ".redacted.har"
}

// WriteFile writes data to out with 0600 permissions, atomically: it writes
// a temporary file in the same directory and renames it into place, so a
// failure at any point leaves no partial file behind and never damages an
// existing one.
//
// It refuses to write over in (the original capture is the only
// unredacted evidence), even through a symlink or hard link, and refuses
// to replace any other existing file unless force is set.
func WriteFile(out, in string, data []byte, force bool) error {
	inInfo, err := os.Stat(in)
	if err != nil {
		return fmt.Errorf("check input: %w", err)
	}
	if outInfo, err := os.Stat(out); err == nil {
		// os.SameFile compares device and inode, so it sees through
		// symlinks, hard links, and different spellings of the same path.
		if os.SameFile(inInfo, outInfo) {
			return fmt.Errorf("%s is the input file; refusing to overwrite it", out)
		}
		if outInfo.IsDir() {
			return fmt.Errorf("%s is a directory", out)
		}
		if !force {
			return fmt.Errorf("%s: %w; use --force to replace it", out, ErrOutputExists)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check output: %w", err)
	}

	// CreateTemp makes the file with 0600 permissions from the start, so
	// the redacted data is never readable by other users, not even briefly.
	tmp, err := os.CreateTemp(filepath.Dir(out), ".ssotrace-*.har.tmp")
	if err != nil {
		return fmt.Errorf("create output: %w", err)
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	// Flush to disk before the rename makes the file visible, so a crash
	// cannot leave a correctly named but empty file.
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fmt.Errorf("set output permissions: %w", err)
	}
	if err := place(tmpName, out, force); err != nil {
		return err
	}
	done = true
	return nil
}

// place moves the finished temporary file to out.
//
// Without force it must never replace a file. The check at the top of
// WriteFile is not enough on its own: a file created at out between that
// check and a rename would be replaced without a word. os.Link closes the
// gap, because creating a link fails if the name is already taken, in the
// same step that claims it. Some file systems (FAT, exFAT, some network
// shares) have no hard links; there the earlier check is the best
// available, and rename is used.
func place(tmp, out string, force bool) error {
	if !force {
		err := os.Link(tmp, out)
		switch {
		case err == nil:
			// out and tmp now name the same file; drop the temporary name.
			// If that fails, the output is still complete and correct.
			_ = os.Remove(tmp)
			return nil
		case errors.Is(err, fs.ErrExist):
			return fmt.Errorf("%s: %w; use --force to replace it", out, ErrOutputExists)
		}
		// No hard links here: fall through to rename.
	}
	if err := os.Rename(tmp, out); err != nil {
		return fmt.Errorf("move output into place: %w", err)
	}
	return nil
}
