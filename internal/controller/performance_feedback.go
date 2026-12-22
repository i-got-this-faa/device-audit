package controller

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/i-got-this-faa/device-audit/internal/controller/auth"
	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

const (
	feedbackWindow = 30 * 24 * time.Hour
	// Overlapping schedules must not ask the same desktop twice in half a day.
	feedbackCooldown = 12 * time.Hour
	// The report lists this many devices, lowest rating first.
	maxFeedbackDevices = 200
)

// A schedule repeats in rounds counted from its creation, and a one-time ask
// has round 0 only. $1 is the deployment and $2 the current time.
const activeFeedback = `
	SELECT f.*, CASE WHEN f.every_days IS NULL THEN 0
	  ELSE floor(extract(epoch FROM $2::timestamptz - f.created_at) / (f.every_days * 86400))::int END AS round
	FROM feedback_schedules f
	WHERE f.deployment_id=$1 AND f.stopped_at IS NULL AND f.created_at <= $2 AND (f.closes_at IS NULL OR f.closes_at > $2)`

func (s *PostgresRepository) FeedbackAsks(ctx context.Context, device string) ([]contracts.PerformanceFeedbackAskV1, error) {
	now := s.now().UTC()
	rows, err := s.db.QueryContext(ctx, `
		SELECT f.schedule_id,f.round,f.times,f.every_days,f.created_at,f.closes_at
		FROM (`+activeFeedback+`) f
		JOIN device_enrollments e ON e.deployment_id=f.deployment_id AND e.device_id=$3 AND e.revoked_at IS NULL
		WHERE (f.all_devices OR EXISTS (SELECT 1 FROM feedback_schedule_devices d
		    WHERE d.deployment_id=f.deployment_id AND d.schedule_id=f.schedule_id AND d.device_id=$3))
		  AND NOT EXISTS (SELECT 1 FROM feedback_answers a WHERE a.deployment_id=f.deployment_id
		    AND a.schedule_id=f.schedule_id AND a.round=f.round AND a.device_id=$3)
		  AND (f.every_days IS NULL OR NOT EXISTS (SELECT 1 FROM feedback_answers a
		    WHERE a.deployment_id=f.deployment_id AND a.device_id=$3 AND a.received_at > $4))
		ORDER BY f.every_days IS NOT NULL,f.created_at,f.schedule_id LIMIT $5`,
		s.deploymentID, now, device, now.Add(-feedbackCooldown), contracts.MaxFeedbackAsks)
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	defer rows.Close()
	asks := []contracts.PerformanceFeedbackAskV1{}
	for rows.Next() {
		var a contracts.PerformanceFeedbackAskV1
		var times []byte
		var every sql.NullInt16
		var created time.Time
		var closes sql.NullTime
		if err := rows.Scan(&a.ScheduleID, &a.Round, &times, &every, &created, &closes); err != nil {
			return nil, repositoryUnavailable(err)
		}
		if err := json.Unmarshal(times, &a.Times); err != nil {
			return nil, repositoryUnavailable(err)
		}
		a.Now = !every.Valid
		a.ClosesAt = closes.Time.UTC()
		if every.Valid {
			a.ClosesAt = created.UTC().Add(time.Duration(a.Round+1) * time.Duration(every.Int16) * 24 * time.Hour)
		}
		asks = append(asks, a)
	}
	return asks, repositoryRowsError(rows)
}

func repositoryRowsError(rows *sql.Rows) error {
	if err := rows.Err(); err != nil {
		return repositoryUnavailable(err)
	}
	return nil
}

// AcceptFeedback keeps one answer per device and round. An identical retry
// succeeds without a second row; any other late answer is unavailable.
func (s *PostgresRepository) AcceptFeedback(ctx context.Context, device string, in contracts.PerformanceFeedbackAnswerV1) (bool, error) {
	if err := in.Validate(); err != nil {
		return false, err
	}
	now := s.now().UTC()
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var active bool
	err = tx.QueryRowContext(ctx, `SELECT revoked_at IS NULL FROM device_enrollments
		WHERE deployment_id=$1 AND device_id=$2 FOR UPDATE`, s.deploymentID, device).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !active {
		return false, errSurveyUnavailable
	}
	if err != nil {
		return false, repositoryUnavailable(err)
	}
	var prior contracts.PerformanceFeedbackAnswerV1
	var issue sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT answer_id,rating,issue FROM feedback_answers
		WHERE deployment_id=$1 AND schedule_id=$2 AND round=$3 AND device_id=$4`, s.deploymentID, in.ScheduleID, in.Round, device).
		Scan(&prior.AnswerID, &prior.Rating, &issue)
	if err == nil {
		if prior.AnswerID == in.AnswerID && prior.Rating == in.Rating && issue.String == in.Issue {
			return false, nil
		}
		return false, errSurveyConflict
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, repositoryUnavailable(err)
	}
	result, err := tx.ExecContext(ctx, `
		INSERT INTO feedback_answers(deployment_id,schedule_id,round,device_id,answer_id,rating,issue,received_at)
		SELECT f.deployment_id,f.schedule_id,f.round,$4,$5,$6,NULLIF($7,''),$2
		FROM (`+activeFeedback+`) f
		WHERE f.schedule_id=$3 AND f.round=$8 AND (f.all_devices OR EXISTS (SELECT 1 FROM feedback_schedule_devices d
		  WHERE d.deployment_id=f.deployment_id AND d.schedule_id=f.schedule_id AND d.device_id=$4))`,
		s.deploymentID, now, in.ScheduleID, device, in.AnswerID, in.Rating, in.Issue, in.Round)
	if err != nil {
		return false, repositoryUnavailable(err)
	}
	if n, err := result.RowsAffected(); err != nil {
		return false, repositoryUnavailable(err)
	} else if n == 0 {
		return false, errSurveyUnavailable
	}
	return true, repositoryCommit(tx)
}

func (s *PostgresRepository) CreateFeedbackSchedule(ctx context.Context, in auth.FeedbackSchedule, issuer, subject string) (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(random[:])
	if in.Times == nil {
		in.Times = []string{}
	}
	slices.Sort(in.Times)
	times, err := json.Marshal(in.Times)
	if err != nil {
		return "", err
	}
	now := s.now().UTC()
	tx, err := s.beginWrite(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	// Lock the deployment so two administrators cannot pass the limit together.
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM controller_deployments WHERE deployment_id=$1 FOR UPDATE`, s.deploymentID); err != nil {
		return "", repositoryUnavailable(err)
	}
	var active int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM (`+activeFeedback+`) f`, s.deploymentID, now).Scan(&active); err != nil {
		return "", repositoryUnavailable(err)
	}
	if active >= contracts.MaxFeedbackAsks {
		return "", auth.ErrFeedbackLimit
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO feedback_schedules(deployment_id,schedule_id,every_days,times,all_devices,created_at,closes_at,created_by_issuer,created_by_subject)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		s.deploymentID, id, in.EveryDays, string(times), in.AllDevices, now, in.ClosesAt, issuer, subject); err != nil {
		return "", repositoryUnavailable(err)
	}
	for _, device := range in.Devices {
		result, err := tx.ExecContext(ctx, `
			INSERT INTO feedback_schedule_devices(deployment_id,schedule_id,device_id)
			SELECT deployment_id,$2,device_id FROM device_enrollments
			WHERE deployment_id=$1 AND device_id=$3 AND revoked_at IS NULL`, s.deploymentID, id, device)
		if err != nil {
			return "", repositoryUnavailable(err)
		}
		if n, err := result.RowsAffected(); err != nil {
			return "", repositoryUnavailable(err)
		} else if n != 1 {
			return "", auth.ErrFeedbackDevice
		}
	}
	return id, repositoryCommit(tx)
}

func (s *PostgresRepository) StopFeedbackSchedule(ctx context.Context, id string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE feedback_schedules SET stopped_at=COALESCE(stopped_at,$3)
		WHERE deployment_id=$1 AND schedule_id=$2`, s.deploymentID, id, s.now().UTC())
	if err != nil {
		return repositoryUnavailable(err)
	}
	if n, err := result.RowsAffected(); err != nil {
		return repositoryUnavailable(err)
	} else if n == 0 {
		return auth.ErrFeedbackSchedule
	}
	return nil
}

// PerformanceFeedback compares the last 30 days with the 30 before. Models
// use each device's current inventory.
func (s *PostgresRepository) PerformanceFeedback(ctx context.Context) (auth.FeedbackReport, error) {
	report := auth.FeedbackReport{Schedules: []auth.FeedbackSchedule{}, Issues: map[string]int{}, Models: []auth.FeedbackModel{}, Devices: []auth.FeedbackDevice{}}
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return report, repositoryUnavailable(err)
	}
	defer tx.Rollback()
	if report.Schedules, err = s.feedbackSchedules(ctx, tx, now); err != nil {
		return report, err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT a.device_id,COALESCE(n.name,''),COALESCE(i.maker,''),COALESCE(i.model,''),a.rating,COALESCE(a.issue,''),a.received_at
		FROM feedback_answers a
		JOIN device_enrollments e USING (deployment_id,device_id)
		LEFT JOIN device_names n USING (deployment_id,device_id)
		LEFT JOIN LATERAL (SELECT inventory->>'manufacturer' AS maker,inventory->>'model' AS model FROM inventory_revisions
		  WHERE deployment_id=a.deployment_id AND device_id=a.device_id ORDER BY revision DESC LIMIT 1) i ON true
		WHERE a.deployment_id=$1 AND a.received_at > $2 AND e.revoked_at IS NULL
		ORDER BY a.received_at DESC,a.schedule_id,a.device_id`, s.deploymentID, now.Add(-2*feedbackWindow))
	if err != nil {
		return report, repositoryUnavailable(err)
	}
	defer rows.Close()
	type modelKey struct{ maker, model string }
	models := map[modelKey]*auth.FeedbackModel{}
	devices := map[string]*auth.FeedbackDevice{}
	for rows.Next() {
		var d auth.FeedbackDevice
		if err := rows.Scan(&d.ID, &d.Name, &d.Manufacturer, &d.Model, &d.Rating, &d.Issue, &d.ReceivedAt); err != nil {
			return report, repositoryUnavailable(err)
		}
		d.ReceivedAt = d.ReceivedAt.UTC()
		key := modelKey{contracts.ComponentMaker(d.Manufacturer), d.Model}
		model := models[key]
		if model == nil {
			model = &auth.FeedbackModel{Manufacturer: key.maker, Model: key.model}
			models[key] = model
		}
		if !d.ReceivedAt.After(now.Add(-feedbackWindow)) {
			report.Previous.Add(d.Rating)
			model.Previous.Add(d.Rating)
			continue
		}
		report.Current.Add(d.Rating)
		model.Current.Add(d.Rating)
		if d.Issue != "" {
			report.Issues[d.Issue]++
		}
		// Rows arrive newest first, so the first one is the latest answer.
		if devices[d.ID] == nil {
			devices[d.ID] = &d
			model.Devices++
		}
		devices[d.ID].Current.Add(d.Rating)
	}
	if err := repositoryRowsError(rows); err != nil {
		return report, err
	}
	for _, m := range models {
		report.Models = append(report.Models, *m)
	}
	// Lowest rated first. Models without a current answer go last.
	average := func(s auth.FeedbackSummary) float64 {
		if s.Average == nil {
			return 6
		}
		return *s.Average
	}
	slices.SortFunc(report.Models, func(a, b auth.FeedbackModel) int {
		return cmp.Or(cmp.Compare(average(a.Current), average(b.Current)), cmp.Compare(a.Manufacturer, b.Manufacturer), cmp.Compare(a.Model, b.Model))
	})
	for _, d := range devices {
		report.Devices = append(report.Devices, *d)
	}
	slices.SortFunc(report.Devices, func(a, b auth.FeedbackDevice) int {
		return cmp.Or(cmp.Compare(a.Rating, b.Rating), cmp.Compare(average(a.Current), average(b.Current)), b.ReceivedAt.Compare(a.ReceivedAt), cmp.Compare(a.ID, b.ID))
	})
	report.Devices = report.Devices[:min(len(report.Devices), maxFeedbackDevices)]
	return report, nil
}

func (s *PostgresRepository) feedbackSchedules(ctx context.Context, tx *sql.Tx, now time.Time) ([]auth.FeedbackSchedule, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT f.schedule_id,f.every_days,f.times,f.all_devices,f.created_at,f.closes_at,
		  (SELECT count(*) FROM device_enrollments e WHERE e.deployment_id=f.deployment_id AND e.revoked_at IS NULL
		    AND (f.all_devices OR EXISTS (SELECT 1 FROM feedback_schedule_devices d
		      WHERE d.deployment_id=e.deployment_id AND d.schedule_id=f.schedule_id AND d.device_id=e.device_id))),
		  (SELECT count(*) FROM feedback_answers a JOIN device_enrollments e USING (deployment_id,device_id)
		    WHERE a.deployment_id=f.deployment_id AND a.schedule_id=f.schedule_id AND a.round=f.round AND e.revoked_at IS NULL)
		FROM (`+activeFeedback+`) f ORDER BY f.created_at DESC,f.schedule_id`, s.deploymentID, now)
	if err != nil {
		return nil, repositoryUnavailable(err)
	}
	defer rows.Close()
	out := []auth.FeedbackSchedule{}
	for rows.Next() {
		var f auth.FeedbackSchedule
		var times []byte
		if err := rows.Scan(&f.ID, &f.EveryDays, &times, &f.AllDevices, &f.CreatedAt, &f.ClosesAt, &f.Eligible, &f.Answered); err != nil {
			return nil, repositoryUnavailable(err)
		}
		if err := json.Unmarshal(times, &f.Times); err != nil {
			return nil, repositoryUnavailable(err)
		}
		out = append(out, f)
	}
	return out, repositoryRowsError(rows)
}
