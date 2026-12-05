// Package migrate reads numbered SQL migration files for the store
// packages. Each store applies them with its own database driver and
// locking.
package migrate

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
)

// File is one migration.
type File struct {
	Version int
	Name    string
	SQL     string
}

// ErrBadName means a migration file name doesn't match NNNN_name.sql.
var ErrBadName = errors.New("migrate: file name must look like 0001_name.sql")

// Load returns every *.sql file in dir, ordered by version. Versions must
// start at 1 and have no gaps or duplicates.
func Load(fsys fs.FS, dir string) ([]File, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, fmt.Errorf("migrate: reading %s: %w", dir, err)
	}
	var files []File
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".sql" {
			continue
		}
		num, _, ok := strings.Cut(e.Name(), "_")
		v, err := strconv.Atoi(num)
		if !ok || err != nil || v < 1 || len(num) != 4 {
			return nil, fmt.Errorf("%w: %s", ErrBadName, e.Name())
		}
		body, err := fs.ReadFile(fsys, path.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("migrate: reading %s: %w", e.Name(), err)
		}
		files = append(files, File{Version: v, Name: e.Name(), SQL: string(body)})
	}
	slices.SortFunc(files, func(a, b File) int { return a.Version - b.Version })
	for i, f := range files {
		if f.Version != i+1 {
			return nil, fmt.Errorf("migrate: expected version %d, found %s", i+1, f.Name)
		}
	}
	return files, nil
}
