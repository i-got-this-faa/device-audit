package pricing

import (
	"encoding/json"
	"testing"
)

func leads(prices ...int64) []Lead {
	out := make([]Lead, len(prices))
	for i, p := range prices {
		out[i] = Lead{Title: "Kingston KVR32S22S8/16 16GB", Currency: "USD", PriceMinor: p}
	}
	return out
}

func value(p *int64) int64 {
	if p == nil {
		return -1
	}
	return *p
}

func TestMakeBracket(t *testing.T) {
	for _, tc := range []struct {
		name               string
		leads              []Lead
		confidence         Confidence
		low, typical, high int64
		used               int
		condition          string
	}{
		{"nothing", nil, ConfidenceUnpriced, -1, -1, -1, 0, ""},
		{"one listing is not a range", leads(4200), ConfidenceLow, 4200, 4200, 4200, 1, "unknown"},
		{"two listings give their range", leads(4000, 5000), ConfidenceMedium, 4000, 4500, 5000, 2, "unknown"},
		{"quartiles of five", leads(4000, 4200, 4400, 4600, 4800), ConfidenceHigh, 4200, 4400, 4600, 5, "unknown"},
		// A $3 cable and a $400 multi-pack price are outside 0.35x..3x the median.
		{"outliers removed", leads(300, 4000, 4200, 4400, 40000), ConfidenceHigh, 4100, 4200, 4300, 3, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := MakeBracket(SearchResult{Provider: "serpapi", Market: "US", Currency: "USD", Leads: tc.leads})
			if b.Confidence != tc.confidence || value(b.LowMinor) != tc.low || value(b.TypicalMinor) != tc.typical ||
				value(b.HighMinor) != tc.high || b.ListingsUsed != tc.used || b.Condition != tc.condition {
				t.Fatalf("got %s %d/%d/%d used %d %s", b.Confidence, value(b.LowMinor), value(b.TypicalMinor), value(b.HighMinor), b.ListingsUsed, b.Condition)
			}
		})
	}
}

func TestMakeBracketDropsAccessoriesUsedAndForeignCurrency(t *testing.T) {
	result := SearchResult{Currency: "USD", Leads: []Lead{
		{Title: "NVMe SSD enclosure for Samsung MZ-V8V1T0", Currency: "USD", PriceMinor: 1500},
		{Title: "Samsung MZ-V8V1T0 lot of 5", Currency: "USD", PriceMinor: 30000},
		{Title: "Samsung MZ-V8V1T0 for parts", Currency: "USD", PriceMinor: 2000},
		{Title: "Samsung MZ-V8V1T0", Currency: "USD", PriceMinor: 6000, Condition: "used"},
		{Title: "Samsung MZ-V8V1T0", Currency: "EUR", PriceMinor: 7000},
		{Title: "Samsung 980 MZ-V8V1T0 1TB", Currency: "USD", PriceMinor: 7900},
	}}
	b := MakeBracket(result)
	if b.Confidence != ConfidenceLow || value(b.TypicalMinor) != 7900 || b.ListingsTotal != 6 {
		t.Fatalf("got %+v", b)
	}
}

func TestMakeBracketPrefersNewListings(t *testing.T) {
	result := SearchResult{Currency: "USD", Leads: []Lead{
		{Title: "Dell 7FMXV battery", Currency: "USD", PriceMinor: 3000, Condition: "refurbished"},
		{Title: "Dell 7FMXV battery", Currency: "USD", PriceMinor: 8000, Condition: "new"},
		{Title: "Dell 7FMXV battery", Currency: "USD", PriceMinor: 9000, Condition: "new"},
	}}
	b := MakeBracket(result)
	if b.Condition != "new" || value(b.LowMinor) != 8000 || value(b.HighMinor) != 9000 {
		t.Fatalf("got %+v", b)
	}
}

// One new listing must not be pooled with refurbished or unlabelled ones.
func TestMakeBracketNeverPoolsConditions(t *testing.T) {
	result := SearchResult{Currency: "USD", Leads: []Lead{
		{Title: "Dell 7FMXV battery", Currency: "USD", PriceMinor: 8000, Condition: "new"},
		{Title: "Dell 7FMXV battery", Currency: "USD", PriceMinor: 3000, Condition: "refurbished"},
		{Title: "Dell 7FMXV battery", Currency: "USD", PriceMinor: 3100, Condition: "refurbished"},
		{Title: "Dell 7FMXV battery", Currency: "USD", PriceMinor: 3200, Condition: "refurbished"},
	}}
	if b := MakeBracket(result); b.Condition != "new" || b.Confidence != ConfidenceLow || value(b.TypicalMinor) != 8000 {
		t.Fatalf("new listing pooled: %+v", b)
	}
	result.Leads = append(result.Leads, Lead{Title: "Dell 7FMXV battery", Currency: "USD", PriceMinor: 7000})
	if b := MakeBracket(result); b.Condition != "unknown" || b.ListingsUsed != 1 || value(b.TypicalMinor) != 7000 {
		t.Fatalf("unknown condition pooled: %+v", b)
	}
	result.Leads = result.Leads[1:4]
	if b := MakeBracket(result); b.Condition != "refurbished" || b.Confidence != ConfidenceHigh {
		t.Fatalf("refurbished only: %+v", b)
	}
	if b := MakeBracket(SearchResult{Currency: "USD", Leads: []Lead{{Title: "x 7FMXV", Currency: "USD", PriceMinor: 1 << 62}}}); b.Confidence != ConfidenceUnpriced {
		t.Fatalf("absurd price accepted: %+v", b)
	}
}

func TestWithBracketKeepsListingsAndAddsBracket(t *testing.T) {
	result := SearchResult{Provider: "serpapi+ebay", Market: "US", Currency: "USD", Leads: []Lead{
		{Title: "a", Currency: "USD", PriceMinor: 4000, Condition: "new"},
		{Title: "b", Currency: "USD", PriceMinor: 4400, Condition: "new"},
		{Title: "c", Currency: "USD", PriceMinor: 4200, Condition: "new"},
	}}
	raw, err := json.Marshal(WithBracket(result))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"provider", "market", "currency", "checked_at", "leads", "stale", "bracket"} {
		if _, ok := got[key]; !ok {
			t.Fatalf("response lacks %q: %s", key, raw)
		}
	}
	var b Bracket
	if err := json.Unmarshal(got["bracket"], &b); err != nil || b.TypicalMinor == nil || *b.TypicalMinor != 4200 || b.Condition != "new" {
		t.Fatalf("bracket: %+v %v", b, err)
	}
}
