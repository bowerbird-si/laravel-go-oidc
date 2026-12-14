package oidc_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

func TestCorePackagesUseStdlibOnly(t *testing.T) {
	const module = "github.com/bowerbird-si/laravel-go-oidc"
	for _, dir := range []string{".", "apple", "internal"} {
		t.Run(dir, func(t *testing.T) {
			checked := 0
			err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if entry.IsDir() {
					if path != dir && (dir != "internal" || strings.HasPrefix(entry.Name(), ".")) {
						return fs.SkipDir
					}
					return nil
				}
				if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
					return nil
				}
				file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
				if err != nil {
					return err
				}
				checked++
				for _, imp := range file.Imports {
					pkg := strings.Trim(imp.Path.Value, `"`)
					if strings.HasPrefix(pkg, module+"/internal/") || (dir == "apple" && pkg == module) {
						continue
					}
					first, _, _ := strings.Cut(pkg, "/")
					if strings.Contains(first, ".") || pkg == "C" {
						t.Errorf("%s imports non-standard package %q", path, pkg)
					}
				}
				return nil
			})
			if err != nil || checked == 0 {
				t.Fatalf("stdlib boundary checked %d files: %v", checked, err)
			}
		})
	}
}
