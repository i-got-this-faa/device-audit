package controller

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

type hardwareSystemView struct {
	Manufacturer  string                    `json:"manufacturer"`
	Model         string                    `json:"model"`
	Serial        *contracts.HardwareSerial `json:"serial,omitempty"`
	BoardSerial   *contracts.HardwareSerial `json:"board_serial,omitempty"`
	ChassisSerial *contracts.HardwareSerial `json:"chassis_serial,omitempty"`
}
type hardwarePartView struct {
	ID           string                    `json:"id"`
	Type         string                    `json:"type"`
	Manufacturer string                    `json:"manufacturer"`
	Model        string                    `json:"model"`
	PartNumber   string                    `json:"part_number"`
	Serial       *contracts.HardwareSerial `json:"serial,omitempty"`
}
type hardwareView struct {
	SerialsWithheld bool               `json:"serials_withheld"`
	ReceivedAt      time.Time          `json:"received_at"`
	System          hardwareSystemView `json:"system"`
	Components      []hardwarePartView `json:"components"`
	IncompleteTypes []string           `json:"incomplete_types"`
	Changes         []hardwareChange   `json:"changes"`
}

func hardwareForConsole(h contracts.HardwareIdentityV1, admin bool) hardwareView {
	// Some firmware aliases the product or manufacturer to the serial field.
	private := []contracts.HardwareSerial{h.System.Serial, h.System.BoardSerial, h.System.ChassisSerial}
	for _, p := range h.Components {
		private = append(private, p.Serial)
	}
	catalog := func(label string) string {
		for _, s := range private {
			if s.Value != nil && strings.EqualFold(label, *s.Value) {
				return ""
			}
		}
		return label
	}
	view := hardwareView{SerialsWithheld: !admin, IncompleteTypes: h.IncompleteTypes, Components: []hardwarePartView{}, Changes: []hardwareChange{}}
	view.System = hardwareSystemView{Manufacturer: catalog(h.System.Manufacturer), Model: catalog(h.System.Model)}
	if admin {
		view.System.Serial = &h.System.Serial
		view.System.BoardSerial = &h.System.BoardSerial
		view.System.ChassisSerial = &h.System.ChassisSerial
	}
	for _, p := range h.Components {
		part := hardwarePartView{ID: p.ID, Type: p.Type, Manufacturer: catalog(p.Manufacturer), Model: catalog(p.Model), PartNumber: catalog(p.PartNumber)}
		if admin {
			part.Serial = &p.Serial
		}
		view.Components = append(view.Components, part)
	}
	return view
}

func (s *PostgresRepository) readHardwareIdentity(ctx context.Context, device string, admin bool) (hardwareView, error) {
	var empty hardwareView
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return empty, ErrRepositoryUnavailable
	}
	defer tx.Rollback()
	var data []byte
	var at time.Time
	err = tx.QueryRowContext(ctx, `SELECT snapshot,received_at FROM hardware_identity WHERE deployment_id=$1 AND device_id=$2`, s.deploymentID, device).Scan(&data, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return empty, ErrRepositoryNotFound
	}
	if err != nil {
		return empty, ErrRepositoryUnavailable
	}
	h, err := contracts.DecodeHardwareIdentityV1(data)
	if err != nil {
		return empty, ErrRepositoryUnavailable
	}
	view := hardwareForConsole(h, admin)
	view.ReceivedAt = at.UTC()
	rows, err := tx.QueryContext(ctx, `SELECT component_id,kind,seen_at FROM hardware_changes
 WHERE deployment_id=$1 AND device_id=$2 ORDER BY seen_at DESC,change_id DESC LIMIT 100`, s.deploymentID, device)
	if err != nil {
		return empty, ErrRepositoryUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var c hardwareChange
		if rows.Scan(&c.ComponentID, &c.Kind, &c.SeenAt) != nil {
			return empty, ErrRepositoryUnavailable
		}
		c.SeenAt = c.SeenAt.UTC()
		view.Changes = append(view.Changes, c)
	}
	if rows.Err() != nil {
		return empty, ErrRepositoryUnavailable
	}
	return view, nil
}

func (s *InventoryService) hardwareIdentity(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	query, err := parseScopedQuery(r, s.repository.deploymentID, false, "device_id")
	if errors.Is(err, ErrDeviceStateScope) {
		http.Error(w, "selected deployment is not available", 403)
		return
	}
	if err != nil || query.Get("device_id") == "" {
		http.Error(w, "invalid device query", 400)
		return
	}
	role, _ := auth.SessionRole(r.Context())
	view, err := s.repository.readHardwareIdentity(r.Context(), query.Get("device_id"), role == auth.RoleAdmin)
	switch {
	case errors.Is(err, ErrRepositoryNotFound):
		http.Error(w, "hardware identity not reported", 404)
	case err != nil:
		http.Error(w, "hardware identity unavailable", 503)
	default:
		writeJSON(w, 200, view)
	}
}
