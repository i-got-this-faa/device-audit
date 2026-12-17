package pricing

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	ebayTokenEndpoint  = "https://api.ebay.com/identity/v1/oauth2/token"
	ebaySearchEndpoint = "https://api.ebay.com/buy/browse/v1/item_summary/search"
	// New, new other, and the certified, excellent, very good, good and
	// seller refurbished grades. Used and for-parts items are never requested.
	ebayConditions = "conditionIds:{1000|1500|2000|2010|2020|2030|2500}"
)

// eBay marketplaces for the supported markets. eBay has no India marketplace.
var ebayMarketplaces = map[string]string{"US": "EBAY_US", "GB": "EBAY_GB", "DE": "EBAY_DE"}

// EBay looks up fixed-price listings through the eBay Browse API with an
// application (client credentials) token. Only the manufacturer and part
// number are sent.
type EBay struct {
	clientID, secret string
	client           *http.Client
	tokenURL         string
	searchURL        string
	mu               sync.Mutex
	token            string
	expires          time.Time
}

// NewEBay takes the eBay application keyset as "client_id:client_secret".
func NewEBay(keyset string) *EBay {
	id, secret, _ := strings.Cut(strings.TrimSpace(keyset), ":")
	return &EBay{clientID: id, secret: secret, tokenURL: ebayTokenEndpoint, searchURL: ebaySearchEndpoint,
		client: &http.Client{Timeout: 7 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (e *EBay) accessToken(ctx context.Context) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.token != "" && time.Until(e.expires) > time.Minute {
		return e.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"https://api.ebay.com/oauth/api_scope"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", ErrUnavailable
	}
	req.SetBasicAuth(e.clientID, e.secret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := e.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", ErrUnavailable
	}
	defer resp.Body.Close()
	var body struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if resp.StatusCode == http.StatusBadRequest {
		return "", ErrKey
	}
	if resp.StatusCode != http.StatusOK {
		return "", providerError(resp.StatusCode)
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body) != nil || body.AccessToken == "" {
		return "", ErrShape
	}
	e.token, e.expires = body.AccessToken, time.Now().Add(time.Duration(body.ExpiresIn)*time.Second)
	return e.token, nil
}

// SupportedMarkets reports the markets eBay Browse covers (no India site).
func (*EBay) SupportedMarkets() []string {
	return []string{"US", "GB", "DE"}
}

func (e *EBay) Lookup(ctx context.Context, part PublicPart, market string) (SearchResult, error) {
	part.Manufacturer, part.PartNumber = strings.TrimSpace(part.Manufacturer), strings.TrimSpace(part.PartNumber)
	if !makerSyntax.MatchString(part.Manufacturer) || !partSyntax.MatchString(part.PartNumber) {
		return SearchResult{}, ErrInvalidPart
	}
	spec, ok := markets[market]
	marketplace, listed := ebayMarketplaces[market]
	if !ok || !listed {
		return SearchResult{}, ErrMarket
	}
	if e == nil || e.clientID == "" || e.secret == "" {
		return SearchResult{}, ErrUnavailable
	}
	token, err := e.accessToken(ctx)
	if err != nil {
		return SearchResult{}, err
	}
	params := url.Values{
		"q":      {part.Manufacturer + " " + part.PartNumber},
		"filter": {ebayConditions + ",buyingOptions:{FIXED_PRICE},priceCurrency:" + spec.currency},
		"limit":  {"50"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.searchURL+"?"+params.Encode(), nil)
	if err != nil {
		return SearchResult{}, ErrUnavailable
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-EBAY-C-MARKETPLACE-ID", marketplace)
	req.Header.Set("Accept", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return SearchResult{}, ctx.Err()
		}
		return SearchResult{}, ErrUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		// Clear only the token this request used; a concurrent request may
		// already have stored a fresh one.
		e.mu.Lock()
		if e.token == token {
			e.token = ""
		}
		e.mu.Unlock()
	}
	if resp.StatusCode != http.StatusOK {
		return SearchResult{}, providerError(resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(data) > maxResponseBytes {
		return SearchResult{}, ErrUnavailable
	}
	var payload struct {
		Total *int `json:"total"`
		Items []struct {
			Title       string `json:"title"`
			ConditionID string `json:"conditionId"`
			ItemWebURL  string `json:"itemWebUrl"`
			Price       struct {
				Value    string `json:"value"`
				Currency string `json:"currency"`
			} `json:"price"`
			Seller struct {
				Username string `json:"username"`
			} `json:"seller"`
		} `json:"itemSummaries"`
	}
	if json.Unmarshal(data, &payload) != nil || (payload.Items == nil && (payload.Total == nil || *payload.Total != 0)) {
		return SearchResult{}, ErrShape
	}
	result := SearchResult{Provider: "ebay", Market: market, Currency: spec.currency, CheckedAt: time.Now().UTC(), Leads: []Lead{}}
	seen := map[string]bool{}
	for _, item := range payload.Items {
		if len(result.Leads) >= 20 {
			break
		}
		price, err := strconv.ParseFloat(item.Price.Value, 64)
		if err != nil || price <= 0 || price > 1e9 || item.Price.Currency != spec.currency ||
			!titleMentionsPart(item.Title, part.PartNumber) || len(item.Title) > 300 {
			continue
		}
		link := publicOfferURL(item.ItemWebURL)
		if link == "" || seen[link] {
			continue
		}
		seen[link] = true
		seller := "eBay"
		if u := strings.TrimSpace(item.Seller.Username); u != "" && len(u) <= 80 {
			seller = "eBay seller " + u
		}
		result.Leads = append(result.Leads, Lead{Title: item.Title, Seller: seller, URL: link, Currency: spec.currency,
			PriceMinor: int64(math.Round(price * 100)), Match: "title_mentions_part_number", Availability: "reported_in_stock",
			Condition: ebayCondition(item.ConditionID)})
	}
	sort.Slice(result.Leads, func(i, j int) bool {
		if result.Leads[i].PriceMinor != result.Leads[j].PriceMinor {
			return result.Leads[i].PriceMinor < result.Leads[j].PriceMinor
		}
		return result.Leads[i].URL < result.Leads[j].URL
	})
	return result, nil
}

func ebayCondition(id string) string {
	switch id {
	case "1000", "1500":
		return "new"
	case "2000", "2010", "2020", "2030", "2500":
		return "refurbished"
	}
	return ""
}

// Fallback asks the secondary provider when the primary is unavailable or
// returns fewer than three listings, and merges both sets of listings.
type Fallback struct{ Primary, Secondary Provider }

// SupportedMarkets returns the union of markets covered by Primary and Secondary.
func (f Fallback) SupportedMarkets() []string {
	combined := map[string]bool{}
	for _, code := range ProviderMarkets(f.Primary) {
		combined[code] = true
	}
	for _, code := range ProviderMarkets(f.Secondary) {
		combined[code] = true
	}
	out := make([]string, 0, len(AllMarkets))
	for _, code := range AllMarkets {
		if combined[code] {
			out = append(out, code)
		}
	}
	return out
}

func (f Fallback) Lookup(ctx context.Context, part PublicPart, market string) (SearchResult, error) {
	primary, err := f.Primary.Lookup(ctx, part, market)
	if err == nil && len(primary.Leads) >= 3 {
		return primary, nil
	}
	if ctx.Err() != nil {
		return SearchResult{}, ctx.Err()
	}
	// The secondary may cover a market the primary does not (eBay has no India site).
	if err != nil && !errors.Is(err, ErrUnavailable) && !errors.Is(err, ErrMarket) {
		return SearchResult{}, err
	}
	secondary, secondErr := f.Secondary.Lookup(ctx, part, market)
	switch {
	case ctx.Err() != nil:
		return SearchResult{}, ctx.Err()
	case secondErr != nil && err != nil:
		if errors.Is(err, ErrMarket) && !errors.Is(secondErr, ErrMarket) {
			return SearchResult{}, secondErr
		}
		return SearchResult{}, err
	case secondErr != nil:
		return primary, nil
	case err != nil:
		return secondary, nil
	}
	merged := primary
	merged.Provider = primary.Provider + "+" + secondary.Provider
	merged.Leads = append([]Lead{}, primary.Leads...)
	seen := make(map[string]bool, len(merged.Leads))
	for _, lead := range merged.Leads {
		seen[lead.URL] = true
	}
	// The same listing can surface through both providers; count it once.
	for _, lead := range secondary.Leads {
		if lead.URL != "" && seen[lead.URL] {
			continue
		}
		seen[lead.URL] = true
		merged.Leads = append(merged.Leads, lead)
	}
	sort.Slice(merged.Leads, func(i, j int) bool { return merged.Leads[i].PriceMinor < merged.Leads[j].PriceMinor })
	return merged, nil
}
