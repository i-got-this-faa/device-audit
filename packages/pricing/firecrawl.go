package pricing

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/html"
)

const firecrawlURL = "https://api.firecrawl.dev/v2/search"
const firecrawlBodyLimit = 6 << 20

// Firecrawl discovers public product pages, then reads retailer-provided linked
// data from those pages. The controller never loads arbitrary merchant URLs.
type Firecrawl struct {
	key    string
	client *http.Client
}

func NewFirecrawl(key string) *Firecrawl {
	return &Firecrawl{key: strings.TrimSpace(key), client: &http.Client{
		Timeout:       8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

var firecrawlLocations = map[string]string{"IN": "India", "US": "United States", "GB": "United Kingdom", "DE": "Germany"}

func (p *Firecrawl) Lookup(ctx context.Context, part PublicPart, market string) (SearchResult, error) {
	part.Manufacturer, part.PartNumber = strings.TrimSpace(part.Manufacturer), strings.TrimSpace(part.PartNumber)
	if !makerSyntax.MatchString(part.Manufacturer) || !partSyntax.MatchString(part.PartNumber) {
		return SearchResult{}, ErrInvalidPart
	}
	spec, ok := markets[market]
	if !ok {
		return SearchResult{}, ErrMarket
	}
	if p == nil || p.key == "" {
		return SearchResult{}, ErrUnavailable
	}
	country := market
	if country == "GB" {
		country = "UK" // Firecrawl uses this spelling for United Kingdom searches.
	}
	request, err := json.Marshal(map[string]any{
		"query": part.Manufacturer + " \"" + part.PartNumber + "\" price " + spec.currency,
		"limit": 4, "sources": []string{"web"}, "country": country, "location": firecrawlLocations[market],
		"safe": true, "ignoreInvalidURLs": true, "timeout": 7400, "highlights": false,
		"scrapeOptions": map[string]any{"formats": []string{"rawHtml"}, "onlyMainContent": false, "maxAge": 0},
	})
	if err != nil {
		return SearchResult{}, ErrUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, firecrawlURL, bytes.NewReader(request))
	if err != nil {
		return SearchResult{}, ErrUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+p.key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return SearchResult{}, ctx.Err()
		}
		return SearchResult{}, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return SearchResult{}, providerError(resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, firecrawlBodyLimit+1))
	if err != nil || len(raw) > firecrawlBodyLimit {
		return SearchResult{}, ErrUnavailable
	}
	var payload struct {
		Success bool            `json:"success"`
		Data    json.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &payload) != nil || !payload.Success || len(payload.Data) == 0 {
		return SearchResult{}, errShape
	}
	var data struct {
		Web []firecrawlPage `json:"web"`
	}
	if json.Unmarshal(payload.Data, &data) != nil {
		// The scrape-enabled search guide also documents a flat data array.
		if json.Unmarshal(payload.Data, &data.Web) != nil {
			return SearchResult{}, errShape
		}
	}
	if data.Web == nil {
		return SearchResult{}, errShape
	}
	result := SearchResult{Provider: "firecrawl", Market: market, Currency: spec.currency, CheckedAt: time.Now().UTC(), Leads: []Lead{}}
	seen := map[string]bool{}
	for _, page := range data.Web[:min(4, len(data.Web))] {
		if page.Metadata.Status != 200 || len(page.RawHTML) == 0 || len(page.RawHTML) > 2<<20 {
			continue
		}
		source := publicOfferURL(page.Metadata.SourceURL)
		if source == "" {
			source = publicOfferURL(page.URL)
		}
		if source == "" || seen[source] {
			continue
		}
		link, err := url.Parse(source)
		if err != nil || len(link.Hostname()) > 120 {
			continue
		}
		// Keep the page that was fetched, not a URL embedded in a product record.
		lead, found := retailerProduct(page.RawHTML, part, spec.currency, source, link.Hostname())
		if found {
			seen[source] = true
			result.Leads = append(result.Leads, lead)
		}
	}
	sort.Slice(result.Leads, func(i, j int) bool {
		if a, b := result.Leads[i], result.Leads[j]; a.PriceMinor != b.PriceMinor {
			return a.PriceMinor < b.PriceMinor
		}
		return result.Leads[i].URL < result.Leads[j].URL
	})
	return result, nil
}

type firecrawlPage struct {
	URL      string `json:"url"`
	RawHTML  string `json:"rawHtml"`
	Metadata struct {
		SourceURL string `json:"sourceURL"`
		Status    int    `json:"statusCode"`
	} `json:"metadata"`
}

var decimalPrice = regexp.MustCompile(`^[0-9]{1,10}(\.[0-9]{1,2})?$`)

func retailerProduct(body string, part PublicPart, currency, source, seller string) (Lead, bool) {
	tokenizer := html.NewTokenizer(strings.NewReader(body))
	var best Lead
	for {
		switch tokenizer.Next() {
		case html.ErrorToken:
			return best, best.PriceMinor > 0
		case html.StartTagToken:
			token := tokenizer.Token()
			if token.Data != "script" {
				continue
			}
			for _, attr := range token.Attr {
				if attr.Key != "type" || !strings.EqualFold(strings.TrimSpace(attr.Val), "application/ld+json") {
					continue
				}
				if tokenizer.Next() != html.TextToken {
					break
				}
				text := tokenizer.Text()
				if len(text) > 256<<10 {
					break
				}
				decoder := json.NewDecoder(bytes.NewReader(text))
				decoder.UseNumber()
				var data any
				if decoder.Decode(&data) == nil && decoder.Decode(new(any)) == io.EOF {
					readProducts(data, part, currency, source, seller, 0, &best)
				}
				break
			}
		}
	}
}

func schemaType(value any, expected string) bool {
	switch v := value.(type) {
	case string:
		return v == expected || v == "https://schema.org/"+expected || v == "http://schema.org/"+expected
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && schemaType(s, expected) {
				return true
			}
		}
	}
	return false
}

func readProducts(value any, part PublicPart, currency, source, seller string, depth int, best *Lead) {
	if depth > 8 {
		return
	}
	switch v := value.(type) {
	case []any:
		for _, item := range v {
			readProducts(item, part, currency, source, seller, depth+1, best)
		}
	case map[string]any:
		if schemaType(v["@type"], "Product") {
			mpn, _ := v["mpn"].(string)
			name, _ := v["name"].(string)
			brand, _ := v["brand"].(string)
			if b, ok := v["brand"].(map[string]any); ok {
				brand, _ = b["name"].(string)
			}
			if !strings.EqualFold(strings.TrimSpace(mpn), part.PartNumber) ||
				!strings.EqualFold(strings.Join(strings.Fields(brand), " "), strings.Join(strings.Fields(part.Manufacturer), " ")) ||
				strings.TrimSpace(name) == "" || len(name) > 300 {
				return
			}
			offers, ok := v["offers"].([]any)
			if !ok {
				offers = []any{v["offers"]}
			}
			for _, offer := range offers {
				entry, ok := offer.(map[string]any)
				if !ok || !schemaType(entry["@type"], "Offer") || entry["priceCurrency"] != currency {
					continue
				}
				price := decimalMinor(entry["price"])
				if price <= 0 || (best.PriceMinor > 0 && best.PriceMinor <= price) {
					continue
				}
				stock := "unknown"
				switch {
				case schemaType(entry["availability"], "InStock"), schemaType(entry["availability"], "LimitedAvailability"):
					stock = "reported_in_stock"
				case schemaType(entry["availability"], "OutOfStock"), schemaType(entry["availability"], "SoldOut"):
					stock = "reported_out_of_stock"
				case schemaType(entry["availability"], "PreOrder"), schemaType(entry["availability"], "BackOrder"):
					stock = "reported_backorder"
				}
				condition := schemaCondition(entry["itemCondition"])
				if condition == ConditionUnknown {
					condition = schemaCondition(v["itemCondition"])
				}
				*best = Lead{Title: name, Seller: seller, URL: source, Currency: currency, PriceMinor: price, Match: MatchRetailerPartNumber, Availability: stock, Condition: condition}
			}
			return
		}
		// Only publisher-declared graph nodes, not arbitrary related items.
		readProducts(v["@graph"], part, currency, source, seller, depth+1, best)
	}
}

func decimalMinor(raw any) int64 {
	var value string
	switch v := raw.(type) {
	case string:
		value = v
	case json.Number:
		value = string(v)
	default:
		return 0
	}
	if !decimalPrice.MatchString(value) {
		return 0
	}
	whole, fractional, _ := strings.Cut(value, ".")
	major, _ := strconv.ParseInt(whole, 10, 64)
	if major > 1_000_000_000 {
		return 0
	}
	minor, _ := strconv.ParseInt((fractional + "00")[:2], 10, 64)
	return major*100 + minor
}
