package main

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/i-got-this-faa/device-audit/packages/pricing"
)

type priceProviderError struct{ error }

type priceConfig struct {
	provider pricing.Provider
	market   string
	budget   int
	freeTier bool
}

func configuredPrices(databaseURL, deploymentID string) (priceConfig, error) {
	var cfg priceConfig
	p, err := partPriceProvider()
	if err != nil {
		return cfg, priceProviderError{err}
	}
	cfg.provider = p
	switch os.Getenv("DEVICE_AUDIT_PART_PRICES_FREE_TIER") {
	case "", "false":
	case "true":
		cfg.freeTier = true
		if p != nil {
			if _, ok := p.(*pricing.Shopping); !ok || databaseURL == "" || deploymentID == "" {
				return cfg, errors.New("free pricing requires PostgreSQL, a deployment ID and SerpApi without fallback")
			}
		}
	default:
		return cfg, errors.New("set DEVICE_AUDIT_PART_PRICES_FREE_TIER to true or false")
	}
	switch os.Getenv("DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED") {
	case "", "false":
		return cfg, nil
	case "true":
	default:
		return cfg, errors.New("set DEVICE_AUDIT_PART_PRICES_SCHEDULE_ENABLED to true or false")
	}
	if cfg.freeTier {
		return cfg, errors.New("disable scheduled pricing for free lookups")
	}
	if p == nil {
		return cfg, errors.New("set DEVICE_AUDIT_PART_PRICES_ENABLED=true with a provider key or disable scheduled pricing")
	}
	if strings.TrimSpace(databaseURL) == "" {
		return cfg, errors.New("set DEVICE_AUDIT_DATABASE_URL to the deployment's PostgreSQL database")
	}
	if deploymentID == "" {
		return cfg, errors.New("configure --deployment-id for the PostgreSQL fleet used by scheduled pricing")
	}
	cfg.market = os.Getenv("DEVICE_AUDIT_PART_PRICES_SCHEDULE_MARKET")
	if markets := pricing.ProviderMarkets(p); !slices.Contains(markets, cfg.market) {
		return cfg, fmt.Errorf("set DEVICE_AUDIT_PART_PRICES_SCHEDULE_MARKET to one of %s", strings.Join(markets, ", "))
	}
	cfg.budget, err = strconv.Atoi(os.Getenv("DEVICE_AUDIT_PART_PRICES_SCHEDULE_DAILY_BUDGET"))
	if err != nil || cfg.budget < 1 || cfg.budget > 200 {
		return cfg, errors.New("set DEVICE_AUDIT_PART_PRICES_SCHEDULE_DAILY_BUDGET to an integer from 1 to 200")
	}
	return cfg, nil
}
