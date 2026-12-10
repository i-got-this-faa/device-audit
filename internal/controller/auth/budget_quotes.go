package auth

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
)

// A reviewed quote is submitted by the administrator for this calculation
// only. It is not persisted or sent to a vendor, provider, or endpoint.
type budgetPartQuote struct {
	DeviceID       string `json:"device_id"`
	ComponentID    string `json:"component_id"`
	PartNumber     string `json:"part_number"`
	SourceURL      string `json:"source_url"`
	Currency       string `json:"currency"`
	QuotedOn       string `json:"quoted_on"`
	ValidThrough   string `json:"valid_through"`
	InstalledMinor *int64 `json:"installed_minor"`
	Compatible     bool   `json:"compatible"`
	CompletePlan   bool   `json:"complete_plan"`
}

var errPartQuote = errors.New("invalid, unreviewed, duplicate or expired component quote")

func readBudgetQuotes(w http.ResponseWriter, r *http.Request, currency string, now time.Time) ([]budgetPartQuote, error) {
	if r.Method == http.MethodGet {
		return []budgetPartQuote{}, nil
	}
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct != "application/json" {
		return nil, errPartQuote
	}
	var body struct {
		Quotes []budgetPartQuote `json:"quotes"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF || len(body.Quotes) == 0 || len(body.Quotes) > 100 {
		return nil, errPartQuote
	}
	today := now.UTC().Truncate(24 * time.Hour)
	seen := make(map[[2]string]bool, len(body.Quotes))
	for _, q := range body.Quotes {
		key := [2]string{q.DeviceID, q.ComponentID}
		quoted, quoteErr := time.Parse(time.DateOnly, q.QuotedOn)
		expires, expiryErr := time.Parse(time.DateOnly, q.ValidThrough)
		if !budgetDeviceID.MatchString(q.DeviceID) || !budgetDeviceID.MatchString(q.ComponentID) || seen[key] ||
			q.Currency != currency || !q.Compatible || !validBudgetSource(q.SourceURL) ||
			q.PartNumber == "" || q.PartNumber != strings.TrimSpace(q.PartNumber) || len(q.PartNumber) > 80 ||
			strings.ContainsFunc(q.PartNumber, unicode.IsControl) ||
			q.InstalledMinor == nil || *q.InstalledMinor < 0 || *q.InstalledMinor > 100_000_000_000 ||
			quoteErr != nil || expiryErr != nil || quoted.After(today) || quoted.Before(today.AddDate(0, 0, -30)) ||
			expires.Before(today) || expires.After(quoted.AddDate(0, 0, 90)) {
			return nil, errPartQuote
		}
		seen[key] = true
	}
	return body.Quotes, nil
}

func validBudgetSource(raw string) bool {
	if len(raw) > 1024 || raw != strings.TrimSpace(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || (u.Port() != "" && u.Port() != "443") {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	return strings.Contains(host, ".") && net.ParseIP(host) == nil && !strings.HasSuffix(host, ".local")
}

// addBudgetQuotes uses reviewed installed amounts instead of any saved all-in
// service estimate. Without an explicit complete-plan review, only a known
// subtotal is shown, even when every entered line has a valid price.
func addBudgetQuotes(item *lifecycle.BudgetDevice, quotes []budgetPartQuote) bool {
	if len(quotes) == 0 {
		return true
	}
	if item.Action != "repair" && item.Action != "upgrade" {
		return false
	}
	item.PartPlanIncomplete = true
	for _, q := range quotes {
		amount := *q.InstalledMinor
		item.Parts = append(item.Parts, lifecycle.BudgetPart{ComponentID: q.ComponentID, InstalledCost: &lifecycle.BudgetRange{Low: amount, High: amount}})
		if q.CompletePlan {
			item.PartPlanIncomplete = false
		}
	}
	return true
}
