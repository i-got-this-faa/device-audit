package main

import (
	"fmt"
	"os"

	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
)

// loadSustainabilityFactors reads the operator factor set. A malformed set
// stops startup instead of producing skewed assessments.
func loadSustainabilityFactors(path string) (*lifecycle.FactorSet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read --sustainability-factors-file: %w", err)
	}
	if len(data) > 1<<20 {
		return nil, fmt.Errorf("--sustainability-factors-file exceeds 1 MiB")
	}
	factors, err := lifecycle.LoadFactorSet(data)
	if err != nil {
		return nil, fmt.Errorf("--sustainability-factors-file: %w", err)
	}
	return factors, nil
}
