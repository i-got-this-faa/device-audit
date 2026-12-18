package pricing

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCatalogueCacheAndStaleFallback(t *testing.T) {
	p := NewShopping("mock-key")
	calls := 0
	p.client.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		if calls > 1 {
			return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(""))}, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"shopping_results":[{"title":"Dell ABC-123","source":"Seller A","link":"https://example.com/part","price":"₹1,500","extracted_price":1500}]}`))}, nil
	})
	c := NewCatalogue(p, nil)
	now := time.Now()
	c.now = func() time.Time { return now }
	part := PublicPart{"Dell", "ABC-123"}
	first, err := c.Lookup(context.Background(), part, "IN", false)
	if err != nil || len(first.Leads) != 1 || first.Stale {
		t.Fatalf("initial lookup: %+v %v", first, err)
	}
	first.Leads[0].Title = "mutated by caller"
	cached, err := c.Lookup(context.Background(), PublicPart{"dell", "abc-123"}, "IN", false)
	if err != nil || calls != 1 || cached.Leads[0].Title != "Dell ABC-123" {
		t.Fatalf("not cached: %+v %v", cached, err)
	}
	stale, err := c.Lookup(context.Background(), part, "IN", true)
	if err != nil || calls != 2 || !stale.Stale || !stale.CheckedAt.Equal(now) || stale.Estimate.Status != EstimateSourced || !stale.ExpiresAt.Equal(now.Add(6*time.Hour)) {
		t.Fatalf("refresh fallback: %+v %v", stale, err)
	}
	now = now.Add(7 * time.Hour)
	stale, err = c.Lookup(context.Background(), part, "IN", false)
	if err != nil || calls != 3 || !stale.Stale {
		t.Fatalf("outdated cache did not refresh: %+v %v", stale, err)
	}
}

type mapStore map[string]SearchResult

func (m mapStore) LoadPartPrice(_ context.Context, part PublicPart, market string) (SearchResult, bool, error) {
	r, ok := m[strings.ToUpper(part.Manufacturer+"|"+part.PartNumber+"|"+market)]
	return r, ok, nil
}

func (m mapStore) SavePartPrice(_ context.Context, part PublicPart, market string, r SearchResult) error {
	m[strings.ToUpper(part.Manufacturer+"|"+part.PartNumber+"|"+market)] = r
	return nil
}

func TestCatalogueStoreSurvivesRestart(t *testing.T) {
	store := mapStore{}
	part := PublicPart{" Kingston ", "KVR32S22S8/16"}
	provider := &stubProvider{result: SearchResult{Provider: "ebay", Market: "US", Currency: "USD", Leads: leads(4)}}
	if _, err := NewCatalogue(provider, store).Lookup(context.Background(), part, "US", false); err != nil {
		t.Fatal(err)
	}
	restarted := NewCatalogue(provider, store)
	got, err := restarted.Lookup(context.Background(), part, "US", false)
	if err != nil || provider.calls != 1 || got.Provider != "ebay" {
		t.Fatalf("restart called the provider again: calls=%d %+v %v", provider.calls, got, err)
	}
	if stored, ok, _ := restarted.Stored(context.Background(), part, "US"); !ok || stored.CheckedAt.IsZero() {
		t.Fatalf("stored result: %+v %v", stored, ok)
	}
}

func TestPricingReadinessReasonsExportedAndMapped(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "catalog.go", nil, 0)
	if err != nil {
		t.Fatalf("parse catalog.go: %v", err)
	}
	consts := map[string]string{}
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
				if !strings.HasPrefix(name.Name, "Readiness") || i >= len(vs.Values) {
					continue
				}
				if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					val, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatalf("unquote %s: %v", name.Name, err)
					}
					consts[name.Name] = val
				}
			}
		}
	}
	if len(consts) == 0 {
		t.Fatal("no Readiness* constants found in catalog.go")
	}

	assigned := map[string]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			return true
		}
		sel, ok := as.Lhs[0].(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "reason" {
			return true
		}
		switch rhs := as.Rhs[0].(type) {
		case *ast.BasicLit:
			if rhs.Kind == token.STRING {
				val, err := strconv.Unquote(rhs.Value)
				if err == nil && val != "" {
					assigned[val] = true
				}
			}
		case *ast.Ident:
			if val, ok := consts[rhs.Name]; ok && val != "" {
				assigned[val] = true
			} else {
				t.Errorf("c.reason assigned unknown identifier %s", rhs.Name)
			}
		}
		return true
	})

	exported := map[string]bool{}
	for _, r := range ReadinessReasons {
		if exported[r] {
			t.Errorf("duplicate reason %q in ReadinessReasons", r)
		}
		exported[r] = true
	}
	for name, val := range consts {
		if !exported[val] {
			t.Errorf("constant %s=%q missing from ReadinessReasons", name, val)
		}
	}
	for val := range assigned {
		if !exported[val] {
			t.Errorf("assigned reason %q missing from ReadinessReasons", val)
		}
	}

	libPath := filepath.Join("..", "..", "apps", "web-console", "dashboard", "src", "lib", "part-prices.ts")
	libBytes, err := os.ReadFile(libPath)
	if err != nil {
		t.Fatalf("read %s: %v", libPath, err)
	}
	lib := string(libBytes)
	start := strings.Index(lib, "export const partPriceReadinessFixes")
	if start < 0 {
		t.Fatalf("%s must export partPriceReadinessFixes", libPath)
	}
	body := lib[start:]
	end := strings.Index(body, "};")
	if end < 0 {
		t.Fatalf("unterminated partPriceReadinessFixes in %s", libPath)
	}
	entryRe := regexp.MustCompile(`(?m)^\s*([a-z0-9_]+)\s*:\s*"([^"]+)"`)
	mapped := map[string]string{}
	for _, m := range entryRe.FindAllStringSubmatch(body[:end], -1) {
		mapped[m[1]] = strings.TrimSpace(m[2])
	}
	var missing, dead []string
	for _, r := range ReadinessReasons {
		if mapped[r] == "" {
			missing = append(missing, r)
		}
	}
	for r := range mapped {
		if !exported[r] {
			dead = append(dead, r)
		}
	}
	sort.Strings(missing)
	sort.Strings(dead)
	if len(missing) > 0 {
		t.Errorf("partPriceReadinessFixes missing fixes for: %v", missing)
	}
	if len(dead) > 0 {
		t.Errorf("partPriceReadinessFixes has dead entries not in ReadinessReasons: %v", dead)
	}

	uiPath := filepath.Join("..", "..", "apps", "web-console", "dashboard", "src", "components", "part-prices.tsx")
	uiBytes, err := os.ReadFile(uiPath)
	if err != nil {
		t.Fatalf("read %s: %v", uiPath, err)
	}
	if !strings.Contains(string(uiBytes), "readPartPriceStatus") {
		t.Errorf("part-prices.tsx must use readPartPriceStatus")
	}
}

func TestPricingErrorReasonsExportedAndMapped(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "catalog.go", nil, 0)
	if err != nil {
		t.Fatalf("parse catalog.go: %v", err)
	}
	consts := map[string]string{}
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
				if !strings.HasPrefix(name.Name, "Error") || i >= len(vs.Values) {
					continue
				}
				if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					val, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatalf("unquote %s: %v", name.Name, err)
					}
					consts[name.Name] = val
				}
			}
		}
	}
	if len(consts) == 0 {
		t.Fatal("no Error* constants found in catalog.go")
	}
	exported := map[string]bool{}
	for _, r := range ErrorReasons {
		if exported[r] {
			t.Errorf("duplicate reason %q in ErrorReasons", r)
		}
		exported[r] = true
	}
	for name, val := range consts {
		if !exported[val] {
			t.Errorf("constant %s=%q missing from ErrorReasons", name, val)
		}
	}

	libPath := filepath.Join("..", "..", "apps", "web-console", "dashboard", "src", "lib", "part-prices.ts")
	libBytes, err := os.ReadFile(libPath)
	if err != nil {
		t.Fatalf("read %s: %v", libPath, err)
	}
	lib := string(libBytes)
	start := strings.Index(lib, "export const partPriceErrorFixes")
	if start < 0 {
		t.Fatalf("%s must export partPriceErrorFixes", libPath)
	}
	body := lib[start:]
	end := strings.Index(body, "\n};")
	if end < 0 {
		t.Fatalf("unterminated partPriceErrorFixes in %s", libPath)
	}
	entryRe := regexp.MustCompile(`(?m)^\s{2}([a-z0-9_]+)\s*:\s*\{`)
	mapped := map[string]bool{}
	for _, m := range entryRe.FindAllStringSubmatch(body[:end], -1) {
		mapped[m[1]] = true
	}
	for _, r := range ErrorReasons {
		if !mapped[r] {
			t.Errorf("partPriceErrorFixes missing fix for %q", r)
		}
	}
	for r := range mapped {
		if !exported[r] {
			t.Errorf("partPriceErrorFixes has dead entry %q not in ErrorReasons", r)
		}
	}

	for _, rel := range []string{"part-prices.tsx", "fleet-part-prices.tsx", "parts-estimate.tsx"} {
		uiPath := filepath.Join("..", "..", "apps", "web-console", "dashboard", "src", "components", rel)
		uiBytes, err := os.ReadFile(uiPath)
		if err != nil {
			t.Fatalf("read %s: %v", uiPath, err)
		}
		text := string(uiBytes)
		if !strings.Contains(text, "formatPartPriceError") {
			t.Errorf("%s must map errors with formatPartPriceError", rel)
		}
		if strings.Contains(text, "DEVICE_AUDIT_PART_PRICES_API_KEY") {
			t.Errorf("%s must not hardcode DEVICE_AUDIT_PART_PRICES_API_KEY", rel)
		}
	}
}
