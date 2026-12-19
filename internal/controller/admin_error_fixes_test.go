package controller

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func loadContractStringConsts(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "packages", "contracts", "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("glob contracts: %v", err)
	}
	fset := token.NewFileSet()
	out := map[string]string{}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, name := range vs.Names {
					if i >= len(vs.Values) {
						continue
					}
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if val, err := strconv.Unquote(lit.Value); err == nil {
							out[name.Name] = val
						}
					}
				}
			}
		}
	}
	return out
}

func resolveReasonExpr(expr ast.Expr, contractConsts map[string]string) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			v, err := strconv.Unquote(e.Value)
			return v, err == nil
		}
	case *ast.SelectorExpr:
		if id, ok := e.X.(*ast.Ident); ok && id.Name == "contracts" {
			v, ok := contractConsts[e.Sel.Name]
			return v, ok
		}
	}
	return "", false
}

// isRepositoryRejectionReason accepts rejection.Reason, the pass-through of a
// RepositoryRejection whose literal reasons this test collects separately.
func isRepositoryRejectionReason(expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Reason" {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == "rejection"
}

// TestAdminRouteRejectionsMappedWithoutDeadCodes derives the exact set of
// EnrollmentErrorV1 reasons reachable from every /admin/* route registered in
// internal/controller and asserts that admin-request.ts maps that exact set
// (with no missing fixes and no dead mesh-only codes) and enroll-device.tsx
// uses the shared mapping.
func TestAdminRouteRejectionsMappedWithoutDeadCodes(t *testing.T) {
	contractConsts := loadContractStringConsts(t)
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("glob controller: %v", err)
	}
	fset := token.NewFileSet()
	funcs := map[string]*ast.FuncDecl{}
	var roots []string

	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			funcs[fn.Name.Name] = fn
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || len(call.Args) < 2 {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Handle" && sel.Sel.Name != "HandleFunc" {
					return true
				}
				lit, ok := call.Args[0].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				route, err := strconv.Unquote(lit.Value)
				if err != nil || !strings.Contains(route, "/admin/") {
					return true
				}
				// Collect every intra-package function/method referenced in the handler chain.
				ast.Inspect(call.Args[1], func(hn ast.Node) bool {
					switch h := hn.(type) {
					case *ast.Ident:
						roots = append(roots, h.Name)
					case *ast.SelectorExpr:
						roots = append(roots, h.Sel.Name)
					}
					return true
				})
				return true
			})
		}
	}
	if len(roots) == 0 {
		t.Fatal("no /admin/* handlers found")
	}

	visited := map[string]bool{}
	queue := append([]string(nil), roots...)
	emitted := map[string]bool{}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if visited[name] {
			continue
		}
		visited[name] = true
		fn, ok := funcs[name]
		if !ok {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.CallExpr:
				switch fun := node.Fun.(type) {
				case *ast.Ident:
					if fun.Name == "enrollmentError" && len(node.Args) >= 2 {
						if r, ok := resolveReasonExpr(node.Args[1], contractConsts); ok {
							emitted[r] = true
						} else if !isRepositoryRejectionReason(node.Args[1]) {
							// A reason held in a variable would escape this check.
							t.Errorf("%s: enrollmentError reason must be a string literal or contracts constant", fset.Position(node.Pos()))
						}
					} else if _, exists := funcs[fun.Name]; exists {
						queue = append(queue, fun.Name)
					}
				case *ast.SelectorExpr:
					if _, exists := funcs[fun.Sel.Name]; exists {
						queue = append(queue, fun.Sel.Name)
					}
				}
			case *ast.CompositeLit:
				id, ok := node.Type.(*ast.Ident)
				if !ok || id.Name != "RepositoryRejection" {
					return true
				}
				for _, elt := range node.Elts {
					kv, ok := elt.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Reason" {
						if r, ok := resolveReasonExpr(kv.Value, contractConsts); ok {
							emitted[r] = true
						} else {
							t.Errorf("%s: RepositoryRejection reason must be a string literal or contracts constant", fset.Position(kv.Pos()))
						}
					}
				}
			}
			return true
		})
	}
	if len(emitted) == 0 {
		t.Fatal("no rejection codes discovered from /admin/* handlers")
	}

	adminReqPath := filepath.Join("..", "..", "apps", "web-console", "dashboard", "src", "lib", "admin-request.ts")
	adminReqBytes, err := os.ReadFile(adminReqPath)
	if err != nil {
		t.Fatalf("read %s: %v", adminReqPath, err)
	}
	adminReq := string(adminReqBytes)
	start := strings.Index(adminReq, "export const adminRejectionFixes")
	if start < 0 {
		t.Fatalf("%s must export adminRejectionFixes", adminReqPath)
	}
	body := adminReq[start:]
	end := strings.Index(body, "};")
	if end < 0 {
		t.Fatalf("unterminated adminRejectionFixes in %s", adminReqPath)
	}
	body = body[:end]
	entryRe := regexp.MustCompile(`(?m)^\s*([a-z0-9_]+)\s*:\s*"([^"]+)"`)
	mapped := map[string]string{}
	for _, m := range entryRe.FindAllStringSubmatch(body, -1) {
		mapped[m[1]] = strings.TrimSpace(m[2])
	}

	var missing, dead []string
	for code := range emitted {
		if mapped[code] == "" {
			missing = append(missing, code)
		}
	}
	for code := range mapped {
		if !emitted[code] {
			dead = append(dead, code)
		}
	}
	sort.Strings(missing)
	sort.Strings(dead)
	if len(missing) > 0 {
		t.Errorf("adminRejectionFixes missing fixes for /admin/* emitted codes: %v", missing)
	}
	if len(dead) > 0 {
		t.Errorf("adminRejectionFixes carries dead mappings not emitted by /admin/* routes: %v", dead)
	}
	if !strings.Contains(adminReq, "adminRejectionFix(") {
		t.Errorf("admin-request.ts does not call adminRejectionFix")
	}

	enrollPath := filepath.Join("..", "..", "apps", "web-console", "dashboard", "src", "components", "enroll-device.tsx")
	enrollBytes, err := os.ReadFile(enrollPath)
	if err != nil {
		t.Fatalf("read %s: %v", enrollPath, err)
	}
	if !strings.Contains(string(enrollBytes), "adminRejectionFix(") {
		t.Errorf("enroll-device.tsx must delegate rejection guidance to adminRejectionFix")
	}
}

// TestOpsHealthAlertsDocumentedInRunbooks derives every Alert* ID from
// ops_health.go and asserts it has a documented response in both
// docs/operations/runbooks.md (section 7) and docs/operations/health-metrics.md.
func TestOpsHealthAlertsDocumentedInRunbooks(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "ops_health.go", nil, 0)
	if err != nil {
		t.Fatalf("parse ops_health.go: %v", err)
	}
	alerts := map[string]string{}
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if !strings.HasPrefix(name.Name, "Alert") || i >= len(vs.Values) {
					continue
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				val, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Fatalf("unquote %s: %v", name.Name, err)
				}
				alerts[name.Name] = val
			}
		}
	}
	if len(alerts) == 0 {
		t.Fatal("no Alert* constants found in ops_health.go")
	}

	runbooksBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "operations", "runbooks.md"))
	if err != nil {
		t.Fatalf("read runbooks.md: %v", err)
	}
	runbooks := string(runbooksBytes)
	secIdx := strings.Index(runbooks, "## 7. Alerts and overload")
	if secIdx < 0 {
		t.Fatal("section '## 7. Alerts and overload' not found in docs/operations/runbooks.md")
	}
	section := runbooks[secIdx:]
	if next := strings.Index(section[3:], "\n## "); next > 0 {
		section = section[:next+3]
	}
	rowRe := regexp.MustCompile(`(?m)^\|([^|]+)\|([^|]+)\|`)
	codeRe := regexp.MustCompile("`([a-z0-9_]+)`")
	runbookAlerts := map[string]string{}
	for _, m := range rowRe.FindAllStringSubmatch(section, -1) {
		response := strings.TrimSpace(m[2])
		if response == "" || strings.HasPrefix(response, "---") || response == "First response" {
			continue
		}
		for _, c := range codeRe.FindAllStringSubmatch(m[1], -1) {
			runbookAlerts[c[1]] = response
		}
	}

	hmBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "operations", "health-metrics.md"))
	if err != nil {
		t.Fatalf("read health-metrics.md: %v", err)
	}
	hm := string(hmBytes)
	hmIdx := strings.Index(hm, "## Runbook")
	if hmIdx < 0 {
		t.Fatal("## Runbook section not found in docs/operations/health-metrics.md")
	}
	hmRunbook := hm[hmIdx:]
	if next := strings.Index(hmRunbook[3:], "\n## "); next > 0 {
		hmRunbook = hmRunbook[:next+3]
	}
	hmEntry := regexp.MustCompile(`(?m)^-\s+\*\*([a-z0-9_]+)\*\*:\s*(\S.+)`)
	hmAlerts := map[string]string{}
	for _, m := range hmEntry.FindAllStringSubmatch(hmRunbook, -1) {
		hmAlerts[m[1]] = strings.TrimSpace(m[2])
	}

	for name, id := range alerts {
		if runbookAlerts[id] == "" {
			t.Errorf("docs/operations/runbooks.md section 7 missing response for %s (%q)", name, id)
		}
		if hmAlerts[id] == "" {
			t.Errorf("docs/operations/health-metrics.md Runbook missing entry for %s (%q)", name, id)
		}
	}
}
