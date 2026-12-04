package main

import (
	"strings"
	"testing"
)

// An anchored deployment's old .env keeps its chain URLs but has no
// descriptor variable. Starting would silently disable anchoring.
func TestChainURLsRequireDescriptor(t *testing.T) {
	if err := requireDescriptorForChainURLs(""); err != nil {
		t.Fatalf("unanchored deployment refused: %v", err)
	}
	if err := requireDescriptorForChainURLs("/config/chain-descriptor.json", "https://rpc.example", "https://signer.example"); err != nil {
		t.Fatalf("anchored deployment refused: %v", err)
	}
	for _, urls := range [][]string{{"https://rpc.example", ""}, {"", "https://signer.example"}, {"", "", "https://independent.example"}} {
		if err := requireDescriptorForChainURLs("", urls...); err == nil || !strings.Contains(err.Error(), "DEVICE_AUDIT_CHAIN_DESCRIPTOR_FILE") {
			t.Fatalf("chain URLs %v without descriptor = %v", urls, err)
		}
	}
}
