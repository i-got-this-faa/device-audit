package controller

import (
	"context"
	"net/http"
)

// enrollmentProgress exposes setup status. The
// configuration itself includes key material and belongs to admitted endpoints.
func (s *EnrollmentService) enrollmentProgress(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), opsProbeTimeout)
	defer cancel()
	var reported bool
	err := s.repository.db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM device_enrollments
		WHERE deployment_id=$1 AND first_endpoint_report_at IS NOT NULL
	)`, s.repository.deploymentID).Scan(&reported)
	if err != nil {
		enrollmentRepositoryError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"mesh_configured": s.meshDelivery != nil, "endpoint_reported": reported, "deployment_ca_included": s.deploymentCA != ""})
}
