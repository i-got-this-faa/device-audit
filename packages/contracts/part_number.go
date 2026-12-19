package contracts

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	MinPartNumberLength = 3
	MaxPartNumberLength = 64
)

var (
	// Canonical manufacturer part numbers are uppercase ASCII tokens separated
	// by single '.', '/' or '-' characters. Leading, trailing or repeated
	// punctuation and whitespace are rejected.
	partNumberPattern = regexp.MustCompile(`^[A-Z0-9]+([./-][A-Z0-9]+)*$`)
	partNumberLetter  = regexp.MustCompile(`[A-Z]`)
	partNumberDigit   = regexp.MustCompile(`[0-9]`)
	// Reject opaque single tokens long enough to carry high-entropy serials.
	partNumberLongToken = regexp.MustCompile(`[A-Z0-9]{25}`)
	// Reject pure-hex values of 8+ hex digits regardless of '.', '/' or '-'
	// separators (covers MAC, EUI-64, UUID, PCI vendor/device IDs and hex serials).
	partNumberPureHex = regexp.MustCompile(`^[A-F0-9]([./-]?[A-F0-9]){7,}$`)
	// Reject embedded hex runs of 10+ hex digits across separators (covers
	// prefixed MAC/UUID/hex bypasses such as M-AB.CD.EF.01.23.45).
	partNumberLongHexRun = regexp.MustCompile(`[A-F0-9]([./-]?[A-F0-9]){9}`)
	// Reject standalone pure-hex tokens of 8+ hex digits (such as M-DEADBEEF).
	partNumberHexToken = regexp.MustCompile(`(^|[./-])[A-F0-9]{8,}([./-]|$)`)
	// Reject adjacent pure-hex tokens that form punctuated hex/MAC/IPv4/PCI
	// bypasses inside a prefixed value (such as M-A1B2.C3D4, X-12.34.56.78,
	// or M-A.B.C.D.E.F).
	partNumberHexPair   = regexp.MustCompile(`(^|[./-])[A-F0-9]{4,}[./-][A-F0-9]{4,}([./-]|$)`)
	partNumberHexQuad   = regexp.MustCompile(`(^|[./-])([A-F0-9]{2,}[./-]){3}[A-F0-9]{2,}([./-]|$)`)
	partNumberHexSextet = regexp.MustCompile(`(^|[./-])([A-F0-9]{1,2}[./-]){5}[A-F0-9]{1,2}([./-]|$)`)
	// Reject 7+ decimal digits across separators (covers numeric serials,
	// phone numbers, SSNs and dotted/slashed digit bypasses).
	partNumberDigitRun = regexp.MustCompile(`[0-9]([./-]?[0-9]){6}`)
	// Reject non-hex UUID 8-4-4-4-12 shapes across any allowed separator.
	partNumberUUIDShape = regexp.MustCompile(`(^|[./-])[A-Z0-9]{8}[./-][A-Z0-9]{4}[./-][A-Z0-9]{4}[./-][A-Z0-9]{4}[./-][A-Z0-9]{12}([./-]|$)`)
	// Reject hostnames, identifier prefixes, hardware bus IDs and placeholders.
	partNumberIdentifierToken = regexp.MustCompile(`(^|[./-])((DESKTOP|LAPTOP|WORKSTATION|HOST|PC|WIN)[./-][A-Z0-9]+|SERIAL|UUID|GUID|MAC|HOSTNAME|ASSET|SERVICE[./-]?TAG|S[./-]N[A-Z0-9]*|SN([A-Z0-9]*[0-9][A-Z0-9]*)?|(IMEI|MEID|UDID|WWID|WWN)[A-Z0-9]*|EUI|NAA|NQN|IQN|PCI|VEN|VID|PID|SUBSYS|ACPI|PNP|UNKNOWN|DEFAULT|NONE|INVALID|OEM|PLACEHOLDER|GENERIC|TBD|TBA|UNDEFINED|UNSPECIFIED|UNAVAILABLE|UNASSIGNED|EMPTY|DUMMY|NULL|NIL|NOT[./-]?APPLICABLE|NOT[./-]?SPECIFIED|N[./-]A|NO[./-]?DIMM)([./-]|$)`)
	// Reject identifier/placeholder words even when concatenated or split by
	// punctuation (such as PARTNUM0, UNDEFINED1 or S.E.R.I.A.L-123).
	partNumberIdentifierWord = regexp.MustCompile(`(S[./-]?E[./-]?R[./-]?I[./-]?A[./-]?L|U[./-]?U[./-]?I[./-]?D|G[./-]?U[./-]?I[./-]?D|H[./-]?O[./-]?S[./-]?T[./-]?N[./-]?A[./-]?M[./-]?E|A[./-]?S[./-]?S[./-]?E[./-]?T|S[./-]?E[./-]?R[./-]?V[./-]?I[./-]?C[./-]?E[./-]?T[./-]?A[./-]?G|P[./-]?A[./-]?R[./-]?T[./-]?N[./-]?U[./-]?M|U[./-]?N[./-]?K[./-]?N[./-]?O[./-]?W[./-]?N|U[./-]?N[./-]?D[./-]?E[./-]?F[./-]?I[./-]?N[./-]?E[./-]?D|U[./-]?N[./-]?S[./-]?P[./-]?E[./-]?C[./-]?I[./-]?F[./-]?I[./-]?E[./-]?D|I[./-]?N[./-]?V[./-]?A[./-]?L[./-]?I[./-]?D|D[./-]?E[./-]?F[./-]?A[./-]?U[./-]?L[./-]?T|P[./-]?L[./-]?A[./-]?C[./-]?E[./-]?H[./-]?O[./-]?L[./-]?D[./-]?E[./-]?R|T[./-]?O[./-]?B[./-]?E[./-]?F[./-]?I[./-]?L[./-]?L[./-]?E[./-]?D)`)
)

// NormalizePartNumber canonicalizes a manufacturer part number sourced strictly
// from catalog fields (SMBIOS type 17 PartNumber for RAM, storage
// ProductId/model for disks). Callers must never pass generic device names,
// PCI vendor/device IDs, battery device names, EDID, or serial/asset fields.
// Ambiguous or identifier-shaped values are rejected rather than guessed.
func NormalizePartNumber(raw string) (string, error) {
	trimmed := strings.Trim(raw, " \t\r\n")
	for _, r := range trimmed {
		if r > 127 || r < 32 {
			return "", fmt.Errorf("invalid component part number")
		}
	}
	canonical := strings.ToUpper(trimmed)
	if err := validatePartNumber(canonical); err != nil {
		return "", err
	}
	return canonical, nil
}

// validatePartNumber validates a canonical wire ComponentV2.PartNumber value.
// It is intentionally separate from validateHardwareLabel so legitimate MPN
// separators ('.', '/', '-') are accepted while serial, UUID, MAC, long-hex,
// hardware-ID, placeholder and punctuation-separated bypasses are rejected.
func validatePartNumber(value string) error {
	if len(value) < MinPartNumberLength || len(value) > MaxPartNumberLength ||
		!partNumberPattern.MatchString(value) ||
		!partNumberLetter.MatchString(value) ||
		!partNumberDigit.MatchString(value) ||
		partNumberLongToken.MatchString(value) ||
		partNumberPureHex.MatchString(value) ||
		partNumberLongHexRun.MatchString(value) ||
		partNumberHexToken.MatchString(value) ||
		partNumberHexPair.MatchString(value) ||
		partNumberHexQuad.MatchString(value) ||
		partNumberHexSextet.MatchString(value) ||
		partNumberDigitRun.MatchString(value) ||
		partNumberUUIDShape.MatchString(value) ||
		partNumberIdentifierToken.MatchString(value) ||
		partNumberIdentifierWord.MatchString(value) {
		return fmt.Errorf("invalid component part number")
	}
	return nil
}
