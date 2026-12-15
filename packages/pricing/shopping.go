// Package pricing looks up public replacement-part price leads. A listing is
// not evidence of compatibility, condition, stock, or a complete installed cost.
package pricing

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

const searchEndpoint = "https://serpapi.com/search.json"
const maxResponseBytes = 2 << 20

var (
	ErrInvalidPart = errors.New("the part needs a public manufacturer and manufacturer part number")
	ErrMarket      = errors.New("unsupported part-price market")
	ErrUnavailable = errors.New("the part-price provider is unavailable")
	partSyntax     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{2,63}$`)
	makerSyntax    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 .&()-]{1,63}$`)
	// Align token boundaries with the accepted part-number punctuation to
	// avoid recommending ABC-1234 when we asked for ABC-123.
	numericPrice = regexp.MustCompile(`^[0-9][0-9 .,  ]*$`)
	partTokens   = regexp.MustCompile(`[A-Za-z0-9]+(?:[._/-][A-Za-z0-9]+)*`)
)

// PublicPart must be populated from a verified public catalog identity or an
// operator's explicit selection. An inventory component's part_number
// qualifies: the inventory contract admits only catalog part numbers. Do not
// pass device IDs, serial numbers, other inventory labels or telemetry here.
type PublicPart struct {
	Manufacturer string
	PartNumber   string
}

type Lead struct {
	Match        string `json:"match"`
	Condition    string `json:"condition"`
	Availability string `json:"availability"`
	Title        string `json:"title"`
	Seller       string `json:"seller"`
	URL          string `json:"url"`
	Currency     string `json:"currency"`
	PriceMinor   int64  `json:"price_minor"`
	// Condition is "new", "refurbished" or "used" when the provider states it,
	// and empty when unknown.
	Condition string `json:"condition,omitempty"`
}

// SearchResult is a point-in-time collection of title-matched leads, not a
// confirmed quote. Buyers still need to check condition, stock, compatibility,
// shipping, labour, and taxes. A zero-length Leads means nothing usable.
type SearchResult struct {
	Provider  string    `json:"provider"`
	Market    string    `json:"market"`
	Currency  string    `json:"currency"`
	CheckedAt time.Time `json:"checked_at"`
	// ExpiresAt is set by Catalogue: after it, the cached result is not
	// served without a new provider check.
	ExpiresAt time.Time `json:"expires_at"`
	Leads     []Lead    `json:"leads"`
	Stale     bool      `json:"stale"`
	Estimate  Estimate  `json:"estimate"`
}

type Shopping struct {
	key    string
	client *http.Client
}

func NewShopping(key string) *Shopping {
	return &Shopping{
		key: strings.TrimSpace(key),
		client: &http.Client{
			Timeout: 7 * time.Second,
			// The API key is in the request URL. Never follow redirects.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

type marketSpec struct {
	currency string
	prefixes []string
}

var markets = map[string]marketSpec{
	"IN": {currency: "INR", prefixes: []string{"₹", "INR", "Rs."}},
	"US": {currency: "USD", prefixes: []string{"$", "USD", "US$"}},
	"GB": {currency: "GBP", prefixes: []string{"£", "GBP"}},
	"DE": {currency: "EUR", prefixes: []string{"€", "EUR"}},
}

func (s *Shopping) Lookup(ctx context.Context, part PublicPart, market string) (SearchResult, error) {
	part.Manufacturer = strings.TrimSpace(part.Manufacturer)
	part.PartNumber = strings.TrimSpace(part.PartNumber)
	if !makerSyntax.MatchString(part.Manufacturer) || !partSyntax.MatchString(part.PartNumber) {
		return SearchResult{}, ErrInvalidPart
	}
	spec, ok := markets[market]
	if !ok {
		return SearchResult{}, ErrMarket
	}
	if s == nil || s.key == "" {
		return SearchResult{}, ErrUnavailable
	}
	params := url.Values{
		"engine": {"google_shopping"}, "gl": {strings.ToLower(market)}, "hl": {"en"},
		"q": {part.Manufacturer + " " + part.PartNumber}, "api_key": {s.key},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, searchEndpoint+"?"+params.Encode(), nil)
	if err != nil {
		return SearchResult{}, ErrUnavailable
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		// Do not return transport errors containing the query-string key.
		if ctx.Err() != nil {
			return SearchResult{}, ctx.Err()
		}
		return SearchResult{}, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return SearchResult{}, providerError(resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(body) > maxResponseBytes {
		return SearchResult{}, ErrUnavailable
	}
	var payload struct {
		Error   string `json:"error"`
		Results []struct {
			Title          string   `json:"title"`
			Source         string   `json:"source"`
			Link           string   `json:"link"`
			ProductLink    string   `json:"product_link"`
			Price          string   `json:"price"`
			ExtractedPrice *float64 `json:"extracted_price"`
			SecondHand     string   `json:"second_hand_condition"`
		} `json:"shopping_results"`
	}
	if json.Unmarshal(body, &payload) != nil {
		return SearchResult{}, errShape
	}
	if payload.Error != "" {
		message := strings.ToLower(payload.Error)
		switch {
		case strings.Contains(message, "api key"):
			return SearchResult{}, errKey
		case strings.Contains(message, "quota"), strings.Contains(message, "search limit"):
			return SearchResult{}, errQuota
		case strings.Contains(message, "hasn't returned any results"), strings.Contains(message, "no results"):
			payload.Results = nil
		default:
			return SearchResult{}, ErrUnavailable
		}
	} else if payload.Results == nil {
		return SearchResult{}, errShape
	}
	result := SearchResult{Provider: "serpapi", Market: market, Currency: spec.currency, CheckedAt: time.Now().UTC(), Leads: []Lead{}}
	seen := map[string]bool{}
	for _, row := range payload.Results {
		if len(result.Leads) >= 20 {
			break
		}
		if row.ExtractedPrice == nil || *row.ExtractedPrice <= 0 || *row.ExtractedPrice > 1e9 ||
			!showsMarketCurrency(row.Price, spec.prefixes) || !titleMentionsPart(row.Title, part.PartNumber) ||
			len(row.Title) > 300 || row.Source == "" || len(row.Source) > 120 {
			continue
		}
		minor := int64(math.Round(*row.ExtractedPrice * 100))
		if minor <= 0 {
			continue
		}
		link := publicOfferURL(row.Link)
		if link == "" {
			link = publicOfferURL(row.ProductLink)
		}
		if link == "" || seen[link] {
			continue
		}
		seen[link] = true
		result.Leads = append(result.Leads, Lead{Title: row.Title, Seller: row.Source, URL: link, Currency: spec.currency, PriceMinor: minor, Match: MatchListingTitle, Availability: "unknown", Condition: listingCondition(row.SecondHand)})
	}
	sort.Slice(result.Leads, func(i, j int) bool {
		if result.Leads[i].PriceMinor != result.Leads[j].PriceMinor {
			return result.Leads[i].PriceMinor < result.Leads[j].PriceMinor
		}
		return result.Leads[i].URL < result.Leads[j].URL
	})
	return result, nil
}

func showsMarketCurrency(price string, markers []string) bool {
	price = strings.TrimSpace(price)
	for _, marker := range markers {
		if rest, ok := strings.CutPrefix(price, marker); ok {
			rest = strings.TrimSpace(rest)
			if numericPrice.MatchString(rest) {
				return true
			}
		}
		if rest, ok := strings.CutSuffix(price, marker); ok {
			rest = strings.TrimSpace(rest)
			if numericPrice.MatchString(rest) {
				return true
			}
		}
	}
	return false
}

func titleMentionsPart(title, part string) bool {
	for _, token := range partTokens.FindAllString(title, -1) {
		if strings.EqualFold(token, part) {
			return true
		}
	}
	return false
}

// Links are displayed, never fetched. Treat them as untrusted provider data.
func publicOfferURL(raw string) string {
	if len(raw) > 4096 {
		return ""
	}
	link, err := url.Parse(raw)
	if err != nil || link.Scheme != "https" || link.User != nil || (link.Port() != "" && link.Port() != "443") {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(link.Hostname()), ".")
	if !strings.Contains(host, ".") || net.ParseIP(host) != nil || strings.HasSuffix(host, ".local") {
		return ""
	}
	for key := range link.Query() {
		if strings.EqualFold(key, "api_key") {
			return ""
		}
	}
	link.Fragment = ""
	return link.String()
}
