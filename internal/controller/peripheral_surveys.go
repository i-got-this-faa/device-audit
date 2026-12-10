package controller

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/packages/peripherals"
)

var (
	errSurveyUnavailable = errors.New("no open survey for this device")
	errSurveyConflict    = errors.New("survey already answered")
)

func (s *PostgresRepository) ActivePeripheralSurvey(ctx context.Context, deviceID string) (*peripherals.Assignment, error) {
	now := s.now().UTC()
	var out peripherals.Assignment
	err := s.db.QueryRowContext(ctx, `
		SELECT c.survey_id,c.opens_at,c.closes_at
		FROM peripheral_survey_devices d
		JOIN peripheral_survey_cycles c USING(deployment_id,survey_id)
		JOIN device_enrollments e USING(deployment_id,device_id)
		LEFT JOIN peripheral_survey_responses r USING(deployment_id,survey_id,device_id)
		WHERE d.deployment_id=$1 AND d.device_id=$2 AND e.revoked_at IS NULL
		  AND c.opens_at <= $3 AND c.closes_at > $3 AND r.device_id IS NULL
		ORDER BY c.opens_at,c.survey_id LIMIT 1`, s.deploymentID, deviceID, now).Scan(&out.SurveyID, &out.OpensAt, &out.ClosesAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, repositoryReadError(err)
	}
	return &out, nil
}

// AcceptPeripheralSurvey persists only one response per enrolled device and
// cycle. It allows an exact retry after closure but never replaces an answer.
func (s *PostgresRepository) AcceptPeripheralSurvey(ctx context.Context, deviceID string, in peripherals.Submission) (bool, error) {
	if err := in.Validate(); err != nil {
		return false, err
	}
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, repositoryReadError(err)
	}
	defer tx.Rollback()
	var opens, closes time.Time
	err = tx.QueryRowContext(ctx, `
		SELECT c.opens_at,c.closes_at FROM peripheral_survey_devices d
		JOIN peripheral_survey_cycles c USING(deployment_id,survey_id)
		JOIN device_enrollments e USING(deployment_id,device_id)
		WHERE d.deployment_id=$1 AND d.survey_id=$2 AND d.device_id=$3 AND e.revoked_at IS NULL
		FOR UPDATE OF d,e`, s.deploymentID, in.SurveyID, deviceID).Scan(&opens, &closes)
	if errors.Is(err, sql.ErrNoRows) {
		return false, errSurveyUnavailable
	}
	if err != nil {
		return false, repositoryReadError(err)
	}
	var prior peripherals.Submission
	err = tx.QueryRowContext(ctx, `
		SELECT response_id,monitor,keyboard,mouse FROM peripheral_survey_responses
		WHERE deployment_id=$1 AND survey_id=$2 AND device_id=$3`, s.deploymentID, in.SurveyID, deviceID).
		Scan(&prior.ResponseID, &prior.Monitor, &prior.Keyboard, &prior.Mouse)
	if err == nil {
		if prior.ResponseID == in.ResponseID && prior.Monitor == in.Monitor && prior.Keyboard == in.Keyboard && prior.Mouse == in.Mouse {
			return false, nil
		}
		return false, errSurveyConflict
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, repositoryReadError(err)
	}
	if now.Before(opens) || !now.Before(closes) {
		return false, errSurveyUnavailable
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO peripheral_survey_responses(deployment_id,survey_id,device_id,response_id,received_at,monitor,keyboard,mouse)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, s.deploymentID, in.SurveyID, deviceID, in.ResponseID, now, in.Monitor, in.Keyboard, in.Mouse)
	if err != nil {
		return false, repositoryReadError(err)
	}
	if err = tx.Commit(); err != nil {
		return false, repositoryReadError(err)
	}
	return true, nil
}

// CreatePeripheralSurvey snapshots the requested active enrollment cohort.
func (s *PostgresRepository) CreatePeripheralSurvey(ctx context.Context, deviceIDs []string, days int) (peripherals.Assignment, error) {
	if len(deviceIDs) < 1 || len(deviceIDs) > 100 || days < 1 || days > 30 {
		return peripherals.Assignment{}, peripherals.ErrInvalidSubmission
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return peripherals.Assignment{}, err
	}
	now := s.now().UTC()
	out := peripherals.Assignment{SurveyID: hex.EncodeToString(random[:]), OpensAt: now, ClosesAt: now.Add(time.Duration(days) * 24 * time.Hour)}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return peripherals.Assignment{}, repositoryReadError(err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `
		INSERT INTO peripheral_survey_cycles(deployment_id,survey_id,opens_at,closes_at) VALUES($1,$2,$3,$4)`,
		s.deploymentID, out.SurveyID, out.OpensAt, out.ClosesAt); err != nil {
		return peripherals.Assignment{}, repositoryReadError(err)
	}
	seen := make(map[string]bool, len(deviceIDs))
	for _, id := range deviceIDs {
		if seen[id] {
			return peripherals.Assignment{}, peripherals.ErrInvalidSubmission
		}
		seen[id] = true
		result, err := tx.ExecContext(ctx, `
			INSERT INTO peripheral_survey_devices(deployment_id,survey_id,device_id)
			SELECT e.deployment_id,$2,e.device_id FROM device_enrollments e
			WHERE e.deployment_id=$1 AND e.device_id=$3 AND e.revoked_at IS NULL`, s.deploymentID, out.SurveyID, id)
		if err != nil {
			return peripherals.Assignment{}, repositoryReadError(err)
		}
		count, err := result.RowsAffected()
		if err != nil {
			return peripherals.Assignment{}, repositoryReadError(err)
		}
		if count != 1 {
			return peripherals.Assignment{}, peripherals.ErrIneligibleDevice
		}
	}
	if err = tx.Commit(); err != nil {
		return peripherals.Assignment{}, repositoryReadError(err)
	}
	return out, nil
}

func (s *PostgresRepository) ListPeripheralSurveys(ctx context.Context) ([]peripherals.Campaign, error) {
	asOf := s.now().UTC()
	rows, err := s.db.QueryContext(ctx, `
		WITH recent AS (SELECT survey_id,opens_at,closes_at FROM peripheral_survey_cycles
		  WHERE deployment_id=$1 ORDER BY opens_at DESC,survey_id LIMIT 32)
		SELECT c.survey_id,c.opens_at,c.closes_at,d.device_id,COALESCE(r.response_id,''),
		  COALESCE(r.received_at,c.opens_at),COALESCE(r.monitor,''),COALESCE(r.keyboard,''),COALESCE(r.mouse,'')
		FROM recent c JOIN peripheral_survey_devices d ON d.survey_id=c.survey_id AND d.deployment_id=$1
		LEFT JOIN peripheral_survey_responses r ON r.deployment_id=d.deployment_id AND r.survey_id=d.survey_id AND r.device_id=d.device_id
		ORDER BY c.opens_at DESC,c.survey_id,d.device_id`, s.deploymentID)
	if err != nil {
		return nil, repositoryReadError(err)
	}
	defer rows.Close()
	type records struct {
		peripherals.Assignment
		ids       []string
		responses []peripherals.Response
	}
	var list []*records
	byID := map[string]*records{}
	for rows.Next() {
		var a peripherals.Assignment
		var r peripherals.Response
		if err := rows.Scan(&a.SurveyID, &a.OpensAt, &a.ClosesAt, &r.DeviceID, &r.ResponseID, &r.ReceivedAt, &r.Monitor, &r.Keyboard, &r.Mouse); err != nil {
			return nil, repositoryReadError(err)
		}
		data := byID[a.SurveyID]
		if data == nil {
			data = &records{Assignment: a}
			byID[a.SurveyID] = data
			list = append(list, data)
		}
		data.ids = append(data.ids, r.DeviceID)
		r.SurveyID = a.SurveyID
		if r.ResponseID != "" {
			data.responses = append(data.responses, r)
		}
	}
	if err = rows.Err(); err != nil {
		return nil, repositoryReadError(err)
	}
	result := make([]peripherals.Campaign, 0, len(list))
	for _, data := range list {
		trend, err := peripherals.SummarizeCycle(peripherals.Cycle{SurveyID: data.SurveyID, OpensAt: data.OpensAt, AsOf: asOf, EligibleDeviceIDs: data.ids}, data.responses)
		if err != nil {
			return nil, repositoryReadError(err)
		}
		result = append(result, peripherals.Campaign{Assignment: data.Assignment, Trend: trend})
	}
	return result, nil
}

func (s *PostgresRepository) latestPeripheralResponse(ctx context.Context, deviceID string) (*webconsole.PeripheralConditionSnapshot, error) {
	var out webconsole.PeripheralConditionSnapshot
	err := s.db.QueryRowContext(ctx, `
		SELECT received_at,monitor,keyboard,mouse FROM peripheral_survey_responses
		WHERE deployment_id=$1 AND device_id=$2 ORDER BY received_at DESC,survey_id DESC LIMIT 1`,
		s.deploymentID, deviceID).Scan(&out.ReceivedAt, &out.Monitor, &out.Keyboard, &out.Mouse)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, repositoryReadError(err)
	}
	return &out, nil
}
