// Analisador estrutural Go (AST real via go/parser).
// Uso: go run . <pasta>  -> JSON com funções, métodos, interfaces e imports por arquivo.
// Deploy: binário/serviço separado (container, VM ou CI). A Vercel não executa este binário arbitrário.
package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type Symbol struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}
type FileReport struct {
	Path    string   `json:"path"`
	Package string   `json:"package"`
	Imports []string `json:"imports"`
	Symbols []Symbol `json:"symbols"`
	IsTest  bool     `json:"isTest"`
}
type Report struct {
	Root  string       `json:"root"`
	Files []FileReport `json:"files"`
}

func analyzeFile(root, path string) (FileReport, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
	if err != nil {
		return FileReport{}, err
	}
	rel, _ := filepath.Rel(root, path)
	rep := FileReport{Path: rel, Package: f.Name.Name, IsTest: strings.HasSuffix(path, "_test.go")}
	for _, imp := range f.Imports {
		rep.Imports = append(rep.Imports, strings.Trim(imp.Path.Value, "\""))
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch d := n.(type) {
		case *ast.FuncDecl:
			kind := "func"
			if d.Recv != nil {
				kind = "method"
			}
			rep.Symbols = append(rep.Symbols, Symbol{rel, fset.Position(d.Pos()).Line, d.Name.Name, kind})
		case *ast.TypeSpec:
			kind := "type"
			if _, ok := d.Type.(*ast.InterfaceType); ok {
				kind = "interface"
			}
			if _, ok := d.Type.(*ast.StructType); ok {
				kind = "struct"
			}
			rep.Symbols = append(rep.Symbols, Symbol{rel, fset.Position(d.Pos()).Line, d.Name.Name, kind})
		}
		return true
	})
	sort.Strings(rep.Imports)
	return rep, nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "uso: go-analyzer <pasta>")
		os.Exit(2)
	}
	root := os.Args[1]
	report := Report{Root: root}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		if strings.Contains(path, "/vendor/") {
			return nil
		}
		rep, err := analyzeFile(root, path)
		if err == nil {
			report.Files = append(report.Files, rep)
		}
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(report)
}
