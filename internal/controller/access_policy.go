package controller

import (
	"net/http"
	"net/url"
)

// parseScopedQuery enforces the selected tenant and query-parameter policy across
// controller endpoints:
//   - Repeated, empty, malformed, or unlisted query keys fail with ErrDeviceStateInvalid (400).
//   - When requireDeployment is true, deployment_id is required and must match deploymentID.
//   - When deployment_id is provided (whether required or optional), a syntactically valid
//     ID that differs from deploymentID fails with ErrDeviceStateScope (403) before any data load.
func parseScopedQuery(r *http.Request, deploymentID string, requireDeployment bool, allowed ...string) (url.Values, error) {
	if r.URL.ForceQuery && r.URL.RawQuery == "" {
		return nil, ErrDeviceStateInvalid
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, ErrDeviceStateInvalid
	}
	for key, values := range query {
		if len(values) != 1 {
			return nil, ErrDeviceStateInvalid
		}
		known := key == "deployment_id"
		for _, name := range allowed {
			known = known || key == name
		}
		if !known {
			return nil, ErrDeviceStateInvalid
		}
	}
	deployment, hasDeployment := query["deployment_id"]
	if requireDeployment && !hasDeployment {
		return nil, ErrDeviceStateInvalid
	}
	if hasDeployment {
		if !repositoryIDPattern.MatchString(deployment[0]) {
			return nil, ErrDeviceStateInvalid
		}
		if deployment[0] != deploymentID {
			return nil, ErrDeviceStateScope
		}
	}
	if dev, hasDevice := query["device_id"]; hasDevice {
		if !repositoryIDPattern.MatchString(dev[0]) {
			return nil, ErrDeviceStateInvalid
		}
	}
	return query, nil
}

func setNoStoreHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}
