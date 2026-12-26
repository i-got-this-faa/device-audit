package contracts

import (
	"slices"
	"strings"
)

// AgentVersionHeader is an additive HTTP request header an endpoint sends with
// mesh evidence. It names the agent build. Controllers without it ignore it.
const AgentVersionHeader = "X-Device-Audit-Agent-Version"

const (
	// ControllerCapabilitiesHeader is an additive HTTP response header the
	// controller includes on discovery, enrollment acceptance, and accepted
	// evidence acknowledgements. Existing strict JSON decoders on older
	// endpoints ignore unknown HTTP headers, preserving controller-first
	// rollout compatibility.
	ControllerCapabilitiesHeader = "X-Device-Audit-Capabilities"

	// CapabilityComponentPartNumber advertises that the controller's telemetry
	// v2 and inventory decoders accept ComponentV2.part_number. Endpoints emit
	// collected components with part_number only after observing this token
	// from the controller.
	CapabilityComponentPartNumber = "component_part_number"

	// CapabilityInstallerTokenRequestV2 advertises that the controller accepts
	// signed device-audit.installer-token-request.v2 exchanges and idempotent
	// receipt recovery on POST /v1/enrollment/installer-tokens. Upgraded
	// endpoints require this token on discovery before sending an installer key.
	CapabilityInstallerTokenRequestV2 = "installer_token_request_v2"

	// CapabilityInstallerDeviceNameV1 advertises that the controller accepts
	// device_name on installer-token-request.v2 and names devices it admits.
	// Endpoints send a chosen name only after observing this token.
	CapabilityInstallerDeviceNameV1 = "installer_device_name_v1"

	CapabilityStartupV1          = "startup_v1"
	CapabilityHardwareIdentityV1 = "hardware_identity_v1"
)

// ControllerCapabilities returns the additive capabilities advertised by this
// controller build.
func ControllerCapabilities() []string {
	return []string{CapabilityComponentPartNumber, CapabilityInstallerTokenRequestV2, CapabilityInstallerDeviceNameV1, CapabilityHardwareIdentityV1, CapabilityStartupV1}
}

// FormatCapabilitiesHeader formats a canonical comma-separated header value.
func FormatCapabilitiesHeader(caps ...string) string {
	var out []string
	for _, cap := range caps {
		cap = strings.TrimSpace(cap)
		if cap != "" && !slices.Contains(out, cap) {
			out = append(out, cap)
		}
	}
	return strings.Join(out, ", ")
}

// ParseCapabilitiesHeader extracts non-empty, deduplicated capability tokens
// from one or more ControllerCapabilitiesHeader values.
func ParseCapabilitiesHeader(headers ...string) []string {
	var out []string
	for _, header := range headers {
		for _, part := range strings.Split(header, ",") {
			token := strings.TrimSpace(part)
			if token != "" && !slices.Contains(out, token) {
				out = append(out, token)
			}
		}
	}
	return out
}

// HasCapabilityHeader reports whether header advertises capability.
func HasCapabilityHeader(header, capability string) bool {
	if capability == "" {
		return false
	}
	return slices.Contains(ParseCapabilitiesHeader(header), capability)
}
