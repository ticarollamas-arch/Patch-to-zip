package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAnalyzeFile(t *testing.T) {
	dir := t.TempDir()
	src := "package demo\n\nimport \"fmt\"\n\ntype Greeter interface{ Greet() string }\n\nfunc Hello() string { return fmt.Sprint(\"ola\") }\n"
	path := filepath.Join(dir, "demo.go")
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := analyzeFile(dir, path)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Package != "demo" || len(rep.Imports) != 1 || len(rep.Symbols) != 2 {
		t.Fatalf("relatório inesperado: %+v", rep)
	}
}
