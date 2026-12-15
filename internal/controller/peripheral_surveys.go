package controller

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"

	webconsole "github.com/i-got-this-faa/device-audit/apps/web-console"
	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/lifecycle"
	"github.com/i-got-this-faa/device-audit/packages/peripherals"
)

var (
	errSurveyUnavailable = errors.New("no open survey for this device")
	errSurveyConflict    = errors.New("survey already answered")
)

// ActivePeripheralSurvey returns the earliest open cycle the device has not
// answered. A cycle with a cooldown is hidden while the device has answered
// any survey within that many days.
func (s *PostgresRepository) ActivePeripheralSurvey(ctx context.Context, deviceID string) (*peripherals.Assignment, error) {
	now := s.now().UTC()
	var out peripherals.Assignment
	var from, until sql.NullInt16
	err := s.db.QueryRowContext(ctx, `
		SELECT c.survey_id,c.opens_at,c.closes_at,c.quiet_from,c.quiet_until,c.defer_hours
		FROM peripheral_survey_devices d
		JOIN peripheral_survey_cycles c USING(deployment_id,survey_id)
		JOIN device_enrollments e USING(deployment_id,device_id)
		LEFT JOIN peripheral_survey_responses r USING(deployment_id,survey_id,device_id)
		WHERE d.deployment_id=$1 AND d.device_id=$2 AND e.revoked_at IS NULL
		  AND c.opens_at <= $3 AND c.closes_at > $3 AND r.device_id IS NULL
		  AND NOT EXISTS (SELECT 1 FROM peripheral_survey_responses p
		    WHERE p.deployment_id=d.deployment_id AND p.device_id=d.device_id
		      AND p.received_at > $3 - make_interval(days => c.cooldown_days))
		ORDER BY c.opens_at,c.survey_id LIMIT 1`, s.deploymentID, deviceID, now).
		Scan(&out.SurveyID, &out.OpensAt, &out.ClosesAt, &from, &until, &out.DeferHours)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, repositoryReadError(err)
	}
	out.QuietFrom, out.QuietUntil = nullHour(from), nullHour(until)
	return &out, nil
}

func nullHour(v sql.NullInt16) *int {
	if !v.Valid {
		return nil
	}
	h := int(v.Int16)
	return &h
}

func nullObserved(o peripherals.Observed) sql.NullString {
	return sql.NullString{String: string(o), Valid: o != ""}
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
	prior := peripherals.Submission{SurveyID: in.SurveyID}
	var mo, ko, so sql.NullString
	err = tx.QueryRowContext(ctx, `
		SELECT response_id,monitor,keyboard,mouse,monitor_observed,keyboard_observed,mouse_observed FROM peripheral_survey_responses
		WHERE deployment_id=$1 AND survey_id=$2 AND device_id=$3`, s.deploymentID, in.SurveyID, deviceID).
		Scan(&prior.ResponseID, &prior.Monitor, &prior.Keyboard, &prior.Mouse, &mo, &ko, &so)
	if err == nil {
		prior.MonitorObserved, prior.KeyboardObserved, prior.MouseObserved = peripherals.Observed(mo.String), peripherals.Observed(ko.String), peripherals.Observed(so.String)
		if prior.SameAnswer(in) {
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
		INSERT INTO peripheral_survey_responses(deployment_id,survey_id,device_id,response_id,received_at,monitor,keyboard,mouse,
		  monitor_observed,keyboard_observed,mouse_observed)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, s.deploymentID, in.SurveyID, deviceID, in.ResponseID, now, in.Monitor, in.Keyboard, in.Mouse,
		nullObserved(in.MonitorObserved), nullObserved(in.KeyboardObserved), nullObserved(in.MouseObserved))
	if err != nil {
		return false, repositoryReadError(err)
	}
	if err = tx.Commit(); err != nil {
		return false, repositoryReadError(err)
	}
	return true, nil
}

// CreatePeripheralSurvey snapshots the requested active enrollment cohort into
// every scheduled cycle. The first cycle opens immediately.
func (s *PostgresRepository) CreatePeripheralSurvey(ctx context.Context, in peripherals.Schedule) ([]peripherals.Assignment, error) {
	in, err := in.Normalize()
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, repositoryReadError(err)
	}
	defer tx.Rollback()
	var out []peripherals.Assignment
	for _, window := range in.Windows(now) {
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			return nil, err
		}
		a := peripherals.Assignment{SurveyID: hex.EncodeToString(random[:]), OpensAt: window[0], ClosesAt: window[1],
			QuietFrom: in.QuietFrom, QuietUntil: in.QuietUntil, DeferHours: in.DeferHours}
		if _, err = tx.ExecContext(ctx, `
			INSERT INTO peripheral_survey_cycles(deployment_id,survey_id,opens_at,closes_at,quiet_from,quiet_until,defer_hours,cooldown_days)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
			s.deploymentID, a.SurveyID, a.OpensAt, a.ClosesAt, in.QuietFrom, in.QuietUntil, in.DeferHours, in.CooldownDays); err != nil {
			return nil, repositoryReadError(err)
		}
		for _, id := range in.DeviceIDs {
			result, err := tx.ExecContext(ctx, `
				INSERT INTO peripheral_survey_devices(deployment_id,survey_id,device_id)
				SELECT e.deployment_id,$2,e.device_id FROM device_enrollments e
				WHERE e.deployment_id=$1 AND e.device_id=$3 AND e.revoked_at IS NULL`, s.deploymentID, a.SurveyID, id)
			if err != nil {
				return nil, repositoryReadError(err)
			}
			count, err := result.RowsAffected()
			if err != nil {
				return nil, repositoryReadError(err)
			}
			if count != 1 {
				return nil, peripherals.ErrIneligibleDevice
			}
		}
		out = append(out, a)
	}
	if err = tx.Commit(); err != nil {
		return nil, repositoryReadError(err)
	}
	return out, nil
}

// ListPeripheralSurveys summarizes the 32 most recent cycles, including
// scheduled ones, which report eligibility only.
func (s *PostgresRepository) ListPeripheralSurveys(ctx context.Context) ([]peripherals.Campaign, error) {
	asOf := s.now().UTC()
	rows, err := s.db.QueryContext(ctx, `
		WITH recent AS (SELECT survey_id,opens_at,closes_at,quiet_from,quiet_until,defer_hours,cooldown_days FROM peripheral_survey_cycles
		  WHERE deployment_id=$1 ORDER BY opens_at DESC,survey_id LIMIT 32)
		SELECT c.survey_id,c.opens_at,c.closes_at,c.quiet_from,c.quiet_until,c.defer_hours,c.cooldown_days,d.device_id,COALESCE(r.response_id,''),
		  COALESCE(r.received_at,c.opens_at),COALESCE(r.monitor,''),COALESCE(r.keyboard,''),COALESCE(r.mouse,'')
		FROM recent c JOIN peripheral_survey_devices d ON d.survey_id=c.survey_id AND d.deployment_id=$1
		LEFT JOIN peripheral_survey_responses r ON r.deployment_id=d.deployment_id AND r.survey_id=d.survey_id AND r.device_id=d.device_id
		ORDER BY c.opens_at DESC,c.survey_id,d.device_id`, s.deploymentID)
	if err != nil {
		return nil, repositoryReadError(err)
	}
	defer rows.Close()
	type records struct {
		peripherals.Campaign
		ids       []string
		responses []peripherals.Response
	}
	var list []*records
	byID := map[string]*records{}
	for rows.Next() {
		var c peripherals.Campaign
		var r peripherals.Response
		var from, until sql.NullInt16
		if err := rows.Scan(&c.SurveyID, &c.OpensAt, &c.ClosesAt, &from, &until, &c.DeferHours, &c.CooldownDays,
			&r.DeviceID, &r.ResponseID, &r.ReceivedAt, &r.Monitor, &r.Keyboard, &r.Mouse); err != nil {
			return nil, repositoryReadError(err)
		}
		c.QuietFrom, c.QuietUntil = nullHour(from), nullHour(until)
		data := byID[c.SurveyID]
		if data == nil {
			data = &records{Campaign: c}
			byID[c.SurveyID] = data
			list = append(list, data)
		}
		data.ids = append(data.ids, r.DeviceID)
		r.SurveyID = c.SurveyID
		if r.ResponseID != "" {
			data.responses = append(data.responses, r)
		}
	}
	if err = rows.Err(); err != nil {
		return nil, repositoryReadError(err)
	}
	result := make([]peripherals.Campaign, 0, len(list))
	for _, data := range list {
		if asOf.Before(data.OpensAt) {
			data.Trend = peripherals.CycleTrend{SurveyID: data.SurveyID, AsOf: asOf, EligibleDevices: len(data.ids)}
		} else {
			data.Trend, err = peripherals.SummarizeCycle(peripherals.Cycle{SurveyID: data.SurveyID, OpensAt: data.OpensAt, AsOf: asOf, EligibleDeviceIDs: data.ids}, data.responses)
			if err != nil {
				return nil, repositoryReadError(err)
			}
		}
		result = append(result, data.Campaign)
	}
	return result, nil
}

// RecordPeripheralReview stores one immutable administrator decision for a
// reported problem. An identical repeat is accepted without change.
func (s *PostgresRepository) RecordPeripheralReview(ctx context.Context, in contracts.PeripheralReviewV1, issuer, subject string) (bool, error) {
	if err := in.Validate(); err != nil || issuer == "" || subject == "" {
		return false, peripherals.ErrInvalidSubmission
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, repositoryReadError(err)
	}
	defer tx.Rollback()
	var monitor, keyboard, mouse peripherals.Condition
	err = tx.QueryRowContext(ctx, `
		SELECT monitor,keyboard,mouse FROM peripheral_survey_responses
		WHERE deployment_id=$1 AND survey_id=$2 AND device_id=$3 FOR SHARE`, s.deploymentID, in.SurveyID, in.DeviceID).
		Scan(&monitor, &keyboard, &mouse)
	if errors.Is(err, sql.ErrNoRows) {
		return false, auth.ErrSurveyReviewTarget
	}
	if err != nil {
		return false, repositoryReadError(err)
	}
	reported := map[string]peripherals.Condition{"monitor": monitor, "keyboard": keyboard, "mouse": mouse}[in.Peripheral]
	if !peripherals.Problem(reported) {
		return false, auth.ErrSurveyReviewProblem
	}
	result, err := tx.ExecContext(ctx, `
		INSERT INTO peripheral_survey_reviews(deployment_id,survey_id,device_id,peripheral,decision,reviewed_at,reviewer_issuer,reviewer_subject)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,
		s.deploymentID, in.SurveyID, in.DeviceID, in.Peripheral, in.Decision, s.now().UTC(), issuer, subject)
	if err != nil {
		return false, repositoryReadError(err)
	}
	if n, err := result.RowsAffected(); err != nil {
		return false, repositoryReadError(err)
	} else if n == 0 {
		var decision string
		if err := tx.QueryRowContext(ctx, `
			SELECT decision FROM peripheral_survey_reviews
			WHERE deployment_id=$1 AND survey_id=$2 AND device_id=$3 AND peripheral=$4`,
			s.deploymentID, in.SurveyID, in.DeviceID, in.Peripheral).Scan(&decision); err != nil {
			return false, repositoryReadError(err)
		}
		if decision != in.Decision {
			return false, auth.ErrSurveyReviewConflict
		}
		return false, nil
	}
	if err = tx.Commit(); err != nil {
		return false, repositoryReadError(err)
	}
	return true, nil
}

// peripheralLifecycle returns the device's recent self-reports and the
// peripheral recommendations derived from the latest one and its reviews.
func (s *PostgresRepository) peripheralLifecycle(ctx context.Context, deviceID string) ([]webconsole.PeripheralConditionSnapshot, *contracts.PeripheralRecommendationsV1, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT survey_id,response_id,received_at,monitor,keyboard,mouse,monitor_observed,keyboard_observed,mouse_observed
		FROM peripheral_survey_responses
		WHERE deployment_id=$1 AND device_id=$2 ORDER BY received_at DESC,survey_id DESC LIMIT 8`, s.deploymentID, deviceID)
	if err != nil {
		return nil, nil, repositoryReadError(err)
	}
	var history []webconsole.PeripheralConditionSnapshot
	var latest *lifecycle.PeripheralReport
	for rows.Next() {
		var r lifecycle.PeripheralReport
		var mo, ko, so sql.NullString
		if err := rows.Scan(&r.Answer.SurveyID, &r.Answer.ResponseID, &r.ReceivedAt, &r.Answer.Monitor, &r.Answer.Keyboard, &r.Answer.Mouse, &mo, &ko, &so); err != nil {
			rows.Close()
			return nil, nil, repositoryReadError(err)
		}
		r.Answer.MonitorObserved, r.Answer.KeyboardObserved, r.Answer.MouseObserved = peripherals.Observed(mo.String), peripherals.Observed(ko.String), peripherals.Observed(so.String)
		if latest == nil {
			copied := r
			latest = &copied
		}
		history = append(history, webconsole.PeripheralConditionSnapshot{SurveyID: r.Answer.SurveyID, ReceivedAt: r.ReceivedAt,
			Monitor: string(r.Answer.Monitor), Keyboard: string(r.Answer.Keyboard), Mouse: string(r.Answer.Mouse)})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, nil, repositoryReadError(err)
	}
	rows.Close()
	var reviews []lifecycle.PeripheralReview
	if latest != nil {
		rows, err := s.db.QueryContext(ctx, `
			SELECT peripheral,decision,reviewed_at FROM peripheral_survey_reviews
			WHERE deployment_id=$1 AND survey_id=$2 AND device_id=$3`, s.deploymentID, latest.Answer.SurveyID, deviceID)
		if err != nil {
			return nil, nil, repositoryReadError(err)
		}
		defer rows.Close()
		for rows.Next() {
			r := lifecycle.PeripheralReview{SurveyID: latest.Answer.SurveyID}
			if err := rows.Scan(&r.Peripheral, &r.Decision, &r.ReviewedAt); err != nil {
				return nil, nil, repositoryReadError(err)
			}
			reviews = append(reviews, r)
		}
		if err := rows.Err(); err != nil {
			return nil, nil, repositoryReadError(err)
		}
	}
	rec := lifecycle.RecommendPeripherals(deviceID, latest, reviews)
	return history, &rec, nil
}
