package qualification

import (
	"archive/zip"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Archive includes only the documents written by this run. Never walk the
// output directory or include terminal logs, marker files, paths or timestamps.
func (r *Bundle) Archive() error {
	file, err := createEvidence(r.dir, "evidence.zip")
	if err != nil {
		return err
	}
	dst := zip.NewWriter(file)
	names := []string{"manifest.json", "summary.md", "matrix.csv", "events.jsonl"}
	for _, name := range append(names, r.artifacts...) {
		path := filepath.Join(r.dir, name)
		info, e := os.Lstat(path)
		if e != nil || !info.Mode().IsRegular() {
			err = errors.New("evidence document is missing or not a regular file")
			break
		}
		src, e := os.Open(path)
		if e != nil {
			err = e
			break
		}
		entry, e := dst.Create(name)
		if e == nil {
			_, e = io.Copy(entry, src)
		}
		err = errors.Join(e, src.Close())
		if err != nil {
			break
		}
	}
	err = errors.Join(err, dst.Close(), file.Sync(), file.Close())
	if err != nil {
		_ = os.Remove(file.Name())
	}
	return err
}
