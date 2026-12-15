package controller

import (
	"context"
	"net/http"
)

// enrollmentProgress exposes only the presence of mesh configuration. The
// configuration itself includes key material and belongs to admitted endpoints.
func (s *EnrollmentService) enrollmentProgress(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), opsProbeTimeout)
	defer cancel()
	var reported bool
	err := s.repository.db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM device_enrollments d
		JOIN device_evidence e ON e.deployment_id=d.deployment_id
			AND e.device_id=d.device_id AND e.sequence=d.last_sequence
		WHERE d.deployment_id=$1 AND convert_from(e.payload_bytes,'UTF8')::json->>'source'='endpoint'
	)`, s.repository.deploymentID).Scan(&reported)
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"mesh_configured": s.meshDelivery != nil, "endpoint_reported": reported})
}
