package auth

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	c "github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

type ComponentStore interface {
	ComponentPrice(context.Context, c.ComponentKey, string) (pricing.FleetPart, error)
	SetManualPrice(ctx context.Context, id, market string, amount int64, note, issuer, subject string) error
	RemoveManualPrice(ctx context.Context, id, market string) error
	ComponentLibrary(context.Context, c.FleetReliabilityRequestV1) (c.ComponentLibrary, error)
}

var libraryID = regexp.MustCompile("^[a-f0-9]{64}$")

type libraryQuery struct {
	id, kind, maker, deviceMaker, sort, market string
	across, desc                               bool
	offset, limit                              int
}

func parseLibraryQuery(raw string) (libraryQuery, bool) {
	q := libraryQuery{limit: 50}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return q, false
	}
	for key, items := range values {
		if len(items) != 1 || items[0] == "" {
			return q, false
		}
		value := items[0]
		switch key {
		case "id":
			if !libraryID.MatchString(value) {
				return q, false
			}
			q.id = value
		case "market":
			if !pricing.ValidMarket(value) {
				return q, false
			}
			q.market = value
		case "type":
			q.kind, err = c.NormalizeHardwareLabel(value)
		case "component_maker", "device_maker":
			maker := c.ComponentMaker(value)
			if maker == "" {
				return q, false
			}
			if key == "component_maker" {
				q.maker = maker
			} else {
				q.deviceMaker = maker
			}
		case "fails_across_makers":
			q.across, err = strconv.ParseBool(value)
		case "offset":
			q.offset, err = strconv.Atoi(value)
		case "limit":
			q.limit, err = strconv.Atoi(value)
		case "sort":
			q.sort, q.desc = strings.CutPrefix(value, "-")
			if !slices.Contains([]string{"type", "manufacturer", "part", "devices", "current", "previous", "trend", "across"}, q.sort) {
				return q, false
			}
		default:
			return q, false
		}
		if err != nil {
			return q, false
		}
	}
	return q, (q.id == "" && q.market == "" || q.id != "" && q.offset == 0) && q.offset >= 0 && q.limit > 0 && q.limit <= 100
}

func (q libraryQuery) page(report *c.ComponentLibrary) {
	entries := report.Entries[:0]
	for _, e := range report.Entries {
		if q.id != "" && q.id != e.ID || q.kind != "" && q.kind != e.Type || q.maker != "" && q.maker != e.Manufacturer || q.across && !e.AcrossMakers {
			continue
		}
		if q.deviceMaker != "" && !slices.ContainsFunc(e.Breakdown, func(b c.ComponentBreakdown) bool { return b.Manufacturer == q.deviceMaker }) {
			continue
		}
		if q.id == "" {
			e.Members = nil
		}
		entries = append(entries, e)
	}
	slices.SortFunc(entries, func(a, b c.ComponentEntry) int {
		var order int
		switch q.sort {
		case "type":
			order = cmp.Compare(a.Type, b.Type)
		case "manufacturer":
			order = cmp.Compare(a.Manufacturer, b.Manufacturer)
		case "part":
			order = cmp.Compare(a.PartNumber+a.Model, b.PartNumber+b.Model)
		case "devices":
			order = cmp.Compare(a.Devices, b.Devices)
		case "current":
			order = cmp.Compare(a.Current.Affected, b.Current.Affected)
		case "previous":
			order = cmp.Compare(a.Previous.Affected, b.Previous.Affected)
		case "trend":
			if a.Trend != nil && b.Trend != nil {
				order = cmp.Compare(*a.Trend, *b.Trend)
			} else if a.Trend != nil {
				return -1
			} else if b.Trend != nil {
				return 1
			}
		case "across":
			if a.AcrossMakers != b.AcrossMakers {
				order = 1
				if b.AcrossMakers {
					order = -1
				}
			}
		default:
			order = cmp.Compare(b.Current.Affected, a.Current.Affected)
		}
		if q.desc {
			order = -order
		}
		return cmp.Or(order, cmp.Compare(a.Manufacturer, b.Manufacturer), cmp.Compare(a.PartNumber+a.Model, b.PartNumber+b.Model), cmp.Compare(a.ID, b.ID))
	})
	report.Total = len(entries)
	entries = entries[min(q.offset, len(entries)):]
	report.Entries = entries[:min(q.limit, len(entries))]
}

func (s *Service) componentLibrary(w http.ResponseWriter, r *http.Request) {
	q, ok := parseLibraryQuery(r.URL.RawQuery)
	if !ok {
		http.Error(w, "invalid component query", 400)
		return
	}
	if s.components == nil {
		http.Error(w, "component library unavailable", 503)
		return
	}
	end := s.now().UTC().Truncate(24 * time.Hour)
	start := end.AddDate(0, 0, -30)
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	report, err := s.components.ComponentLibrary(ctx, c.FleetReliabilityRequestV1{
		SchemaVersion: c.FleetReliabilityRequestV1Version, GroupBy: c.ReliabilityByComponentMakerModel,
		ReliabilityWindowV1: c.ReliabilityWindowV1{Start: start, End: end},
		BaselineWindow:      &c.ReliabilityWindowV1{Start: start.AddDate(0, 0, -30), End: start},
		MinCohortDevices:    webconsole.InsightsMinCohortDevices, MinObservedDeviceDays: webconsole.InsightsMinObservedDeviceDays,
	})
	if err != nil {
		http.Error(w, "component library unavailable", 503)
		return
	}
	q.page(&report)
	if q.id != "" && report.Total == 0 {
		http.Error(w, "component not found", 404)
		return
	}
	reply := struct {
		c.ComponentLibrary
		Estimate *pricing.Bracket     `json:"estimate,omitempty"`
		Manual   *pricing.ManualPrice `json:"manual,omitempty"`
		Currency string               `json:"currency,omitempty"`
	}{ComponentLibrary: report}
	if q.market != "" {
		part, err := s.components.ComponentPrice(ctx, report.Entries[0].ComponentKey, q.market)
		if err != nil {
			http.Error(w, "component prices unavailable", 503)
			return
		}
		reply.Currency = pricing.NewPartsEstimate(q.market).Currency
		if b := part.Estimate(q.market, s.now()); b != nil && !b.Stale && b.TypicalMinor != nil {
			reply.Estimate = b
		}
		current, _ := sessionFrom(ctx)
		if current.Role == RoleAdmin {
			reply.Manual = part.Manual
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}

func (s *Service) saveComponentPrice(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID     string `json:"id"`
		Market string `json:"market"`
		Amount int64  `json:"amount_minor"`
		Note   string `json:"note"`
	}
	if !decodeConsoleJSON(w, r, 4096, &in) || !libraryID.MatchString(in.ID) || !pricing.ValidMarket(in.Market) || !pricing.ValidAmount(in.Amount) || len([]rune(in.Note)) > 500 || strings.ContainsRune(in.Note, 0) {
		http.Error(w, "invalid component price", 400)
		return
	}
	issuer, subject, _ := SessionIdentity(r.Context())
	if s.components == nil || s.components.SetManualPrice(r.Context(), in.ID, in.Market, in.Amount, strings.TrimSpace(in.Note), issuer, subject) != nil {
		http.Error(w, "component prices unavailable", 503)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) removeComponentPrice(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID     string `json:"id"`
		Market string `json:"market"`
	}
	if !decodeConsoleJSON(w, r, 2048, &in) || !libraryID.MatchString(in.ID) || !pricing.ValidMarket(in.Market) {
		http.Error(w, "invalid component price", 400)
		return
	}
	if s.components == nil || s.components.RemoveManualPrice(r.Context(), in.ID, in.Market) != nil {
		http.Error(w, "component prices unavailable", 503)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
