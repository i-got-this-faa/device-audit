package webconsole

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
	"github.com/i-got-this-faa/device-audit/packages/federated"
)

// WEB04 #49: federated round inspection. The console shows what the durable
// round, update, aggregation, evaluation and promotion records say, and keeps
// each stage separate: a successful aggregation is a candidate, never a
// promotion, and only a stored promotion decision says a model became active.

// ErrFederatedEvidenceDenied reports that a stored aggregation, evaluation or
// promotion record failed its integrity check. The page then shows no metrics
// or decision from that round.
var ErrFederatedEvidenceDenied = errors.New("federated round evidence denied")

// FederatedRoundSummary is one row of the round list.
type FederatedRoundSummary struct {
	RoundID          string
	Status           federated.RoundStatus
	BaseModelVersion string
	CandidateID      string
	OpenedAt         time.Time
	Deadline         time.Time
	Listed, Admitted int
}

// FederatedUpdateSummary is one accepted participant update without its weights.
type FederatedUpdateSummary struct {
	DeviceID    string
	Sequence    uint64
	SampleCount uint32
	AcceptedAt  time.Time
}

// FederatedRoundSnapshot is everything stored about one round. A nil
// aggregation, evaluation or promotion means that stage has no record.
type FederatedRoundSnapshot struct {
	Record      federated.RoundRecord
	Updates     []FederatedUpdateSummary
	DeviceNames map[string]string
	Aggregation *federated.AggregationRecord
	Evaluation  *contracts.ModelEvaluationV1
	Promotion   *contracts.ModelPromotionV1
}

// FederatedReader is the durable federated store the console reads. Rounds
// are listed newest first; after is the opaque cursor from a previous page.
type FederatedReader interface {
	FederatedRounds(ctx context.Context, after string, limit int) ([]FederatedRoundSummary, string, error)
	FederatedRound(ctx context.Context, roundID string) (FederatedRoundSnapshot, error)
}

// FederatedPageSize bounds one list page.
const FederatedPageSize = 25

var (
	roundIDPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	roundCursorLike = regexp.MustCompile(`^[A-Za-z0-9._:~-]{1,512}$`)
)

// IsFederatedPath extends the login return allowlist to federated pages.
func IsFederatedPath(path string) bool {
	if path == "/console/federated" {
		return true
	}
	id, ok := strings.CutPrefix(path, "/console/federated/")
	return ok && roundIDPattern.MatchString(id)
}

func federatedRoundURL(id string) string { return "/console/federated/" + url.PathEscape(id) }

func formatConsoleTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func roundStatusLabel(status federated.RoundStatus) string {
	switch status {
	case federated.RoundOpen:
		return "Open"
	case federated.RoundClosed:
		return "Closed"
	case federated.RoundCancelled:
		return "Cancelled"
	}
	return "Unknown status"
}

type FederatedRoundRow struct {
	RoundID, URL, Status, StatusLabel string
	BaseModelVersion, CandidateID     string
	OpenedAt, Deadline                string
	Participants                      string
}

// FederatedListView is the round list. State is ready, empty, not-configured,
// invalid or error.
type FederatedListView struct {
	State   string
	Rounds  []FederatedRoundRow
	NextURL string
	Paged   bool
}

// FederatedRounds renders one page of the round list.
func FederatedRounds(ctx context.Context, reader FederatedReader, query url.Values) (*FederatedListView, int, error) {
	view := &FederatedListView{}
	for key, values := range query {
		if key != "after" || len(values) != 1 || !roundCursorLike.MatchString(values[0]) {
			view.State = "invalid"
			return view, http.StatusBadRequest, nil
		}
	}
	if reader == nil {
		view.State = "not-configured"
		return view, http.StatusServiceUnavailable, nil
	}
	after := query.Get("after")
	view.Paged = after != ""
	rounds, next, err := reader.FederatedRounds(ctx, after, FederatedPageSize)
	if errors.Is(err, ErrFederatedCursorInvalid) {
		view.State = "invalid"
		return view, http.StatusBadRequest, nil
	}
	if err != nil {
		view.State = "error"
		return view, http.StatusServiceUnavailable, err
	}
	for _, r := range rounds {
		view.Rounds = append(view.Rounds, FederatedRoundRow{RoundID: r.RoundID, URL: federatedRoundURL(r.RoundID), Status: string(r.Status),
			StatusLabel: roundStatusLabel(r.Status), BaseModelVersion: r.BaseModelVersion, CandidateID: r.CandidateID,
			OpenedAt: formatConsoleTime(r.OpenedAt), Deadline: formatConsoleTime(r.Deadline),
			Participants: fmt.Sprintf("%d admitted of %d listed", r.Admitted, r.Listed)})
	}
	if next != "" {
		view.NextURL = "/console/federated?after=" + url.QueryEscape(next)
	}
	view.State = "ready"
	if len(view.Rounds) == 0 {
		view.State = "empty"
	}
	return view, http.StatusOK, nil
}

// ErrFederatedCursorInvalid is returned by a reader for a cursor it did not issue.
var ErrFederatedCursorInvalid = errors.New("invalid page cursor")

type FederatedParticipantRow struct {
	DeviceID, DeviceName, Eligibility, Reason string
	State, StateLabel                         string
	AdmittedAt                                string
	Sequence                                  uint64
	SampleCount                               uint32
	HasUpdate                                 bool
}

type FederatedTransitionRow struct{ From, To, Reason, At, By string }

type FederatedMetricRow struct {
	Name                string
	Point, Lower, Upper string
}

type FederatedStage struct {
	// State is a stable token for tests and styling; Label and Explanation are prose.
	State, Label, Explanation string
}

type FederatedCheckRow struct{ Gate, Metric, Candidate, Active, Status string }

// FederatedRoundView is one round. State is ready, not-configured, not-found,
// invalid, denied or error.
type FederatedRoundView struct {
	State, RoundID, Status, StatusLabel string
	BaseModelVersion, BaseModelSHA256   string
	CandidateID, FeatureVersion         string
	OpenedAt, Deadline                  string
	MinParticipants                     uint32
	Participants                        []FederatedParticipantRow
	Dropped                             int
	Transitions                         []FederatedTransitionRow
	Outcome                             FederatedStage
	Aggregation                         FederatedStage
	CandidateModelVersion               string
	CandidateModelSHA256                string
	TotalSamples                        uint64
	WeightingPolicy                     string
	Evaluation                          FederatedStage
	EvaluationSHA256                    string
	EvaluationPolicy                    string
	EvaluationReasons                   []string
	Metrics                             []FederatedMetricRow
	Promotion                           FederatedStage
	PromotionReasons                    []string
	PromotionChecks                     []FederatedCheckRow
	Baseline                            string
	DecidedAt, DecidedBy                string
	Artifact                            FederatedStage
	ArtifactURL                         string
}

func formatMetric(v float64) string { return fmt.Sprintf("%.4g", v) }

// FederatedRound renders one round. Admins get the candidate artifact link;
// viewers see an explicit denied state for it.
func FederatedRound(ctx context.Context, reader FederatedReader, query url.Values, roundID string, admin bool) (*FederatedRoundView, int, error) {
	view := &FederatedRoundView{RoundID: roundID}
	if len(query) != 0 || !roundIDPattern.MatchString(roundID) {
		view.State = "invalid"
		return view, http.StatusBadRequest, nil
	}
	if reader == nil {
		view.State = "not-configured"
		return view, http.StatusServiceUnavailable, nil
	}
	snapshot, err := reader.FederatedRound(ctx, roundID)
	switch {
	case errors.Is(err, federated.ErrRoundNotFound):
		view.State = "not-found"
		return view, http.StatusNotFound, nil
	case errors.Is(err, ErrFederatedEvidenceDenied):
		// No stage of a round whose records fail verification is shown.
		view.State = "denied"
		return view, http.StatusBadGateway, nil
	case err != nil:
		view.State = "error"
		return view, http.StatusServiceUnavailable, err
	}
	buildFederatedRound(view, snapshot, admin)
	view.State = "ready"
	return view, http.StatusOK, nil
}

func buildFederatedRound(view *FederatedRoundView, s FederatedRoundSnapshot, admin bool) {
	round, status := s.Record.Round, s.Record.Status
	view.Status, view.StatusLabel = string(status), roundStatusLabel(status)
	view.BaseModelVersion, view.BaseModelSHA256 = round.BaseModelVersion, round.BaseModelSHA256
	view.CandidateID, view.FeatureVersion = round.CandidateID, round.FeatureVersion
	view.OpenedAt, view.Deadline, view.MinParticipants = round.OpenedAt, round.Deadline, round.MinParticipants

	admitted := map[string]time.Time{}
	for _, a := range s.Record.Accepted {
		admitted[a.DeviceID] = a.AcceptedAt
	}
	updates := map[string]FederatedUpdateSummary{}
	for _, u := range s.Updates {
		updates[u.DeviceID] = u
	}
	aggregated := map[string]bool{}
	succeeded := s.Aggregation != nil && s.Aggregation.Status == federated.AggregationSucceeded
	if succeeded {
		for _, p := range s.Aggregation.Participants {
			aggregated[p.DeviceID] = true
		}
	}
	finished := status != federated.RoundOpen
	participants := append([]contracts.FederatedParticipantV1(nil), round.Participants...)
	sort.Slice(participants, func(i, j int) bool { return participants[i].DeviceID < participants[j].DeviceID })
	for _, p := range participants {
		row := FederatedParticipantRow{DeviceID: p.DeviceID, DeviceName: s.DeviceNames[p.DeviceID], Eligibility: p.Eligibility}
		if p.Reason != nil {
			row.Reason = *p.Reason
		}
		at, wasAdmitted := admitted[p.DeviceID]
		if wasAdmitted {
			row.AdmittedAt = formatConsoleTime(at)
		}
		update, hasUpdate := updates[p.DeviceID]
		if hasUpdate {
			row.HasUpdate, row.Sequence, row.SampleCount = true, update.Sequence, update.SampleCount
		}
		switch {
		case p.Eligibility != "eligible":
			row.State, row.StateLabel = "ineligible", "Ineligible"
		case hasUpdate && aggregated[p.DeviceID]:
			row.State, row.StateLabel = "aggregated", "Update included in the candidate"
		case hasUpdate && succeeded:
			row.State, row.StateLabel = "excluded", "Update accepted but not in the candidate"
		case hasUpdate:
			row.State, row.StateLabel = "update", "Update accepted"
		case !finished && wasAdmitted:
			row.State, row.StateLabel = "awaiting", "Admitted, awaiting update"
		case !finished:
			row.State, row.StateLabel = "listed", "Listed, not yet admitted"
		case wasAdmitted:
			row.State, row.StateLabel = "dropped", "Dropped: admitted but no update before the round ended"
		default:
			row.State, row.StateLabel = "dropped", "Dropped: never admitted"
		}
		if row.State == "dropped" {
			view.Dropped++
		}
		view.Participants = append(view.Participants, row)
	}
	for _, t := range s.Record.Transitions {
		row := FederatedTransitionRow{From: string(t.From), To: string(t.To), Reason: t.Reason, At: formatConsoleTime(t.At), By: "Controller (deadline)"}
		if row.From == "" {
			row.From = "—"
		}
		if t.By != nil {
			row.By = t.By.Subject
		}
		view.Transitions = append(view.Transitions, row)
	}

	switch {
	case s.Aggregation == nil && status == federated.RoundOpen:
		view.Aggregation = FederatedStage{"pending", "Not aggregated", "The round is open. Aggregation runs only after the deadline."}
	case s.Aggregation == nil && status == federated.RoundCancelled:
		view.Aggregation = FederatedStage{"failed", "No aggregation: round cancelled", "An administrator cancelled the round, so no candidate can come from it."}
	case s.Aggregation == nil:
		view.Aggregation = FederatedStage{"not-run", "Aggregation not run", "The round closed, but no aggregation has been recorded."}
	case !succeeded:
		view.Aggregation = FederatedStage{"failed", "Aggregation failed", aggregationFailure(s.Aggregation.FailureReason, round.MinParticipants)}
	default:
		a := s.Aggregation
		view.Aggregation = FederatedStage{"succeeded", "Candidate aggregated",
			"Aggregation produced an unapproved candidate. Aggregation success is not a promotion: the candidate is not used for health until a held-out evaluation passes and a promotion is recorded."}
		view.CandidateModelVersion, view.CandidateModelSHA256 = a.CandidateModelVersion, a.CandidateModelSHA256
		view.TotalSamples, view.WeightingPolicy = a.TotalSamples, a.WeightingPolicy
	}

	switch {
	case !succeeded:
		view.Evaluation = FederatedStage{"none", "No candidate to evaluate", ""}
	case s.Evaluation == nil:
		view.Evaluation = FederatedStage{"none", "Not evaluated", "No held-out evaluation has been submitted for this candidate."}
	default:
		e := s.Evaluation
		view.EvaluationSHA256, view.EvaluationPolicy, view.EvaluationReasons = e.EvaluationSHA256, e.PolicyVersion, e.Reasons
		switch e.Verdict {
		case contracts.ModelEvaluationPass:
			view.Evaluation = FederatedStage{"pass", "Held-out evaluation passed", "Every ML05 gate passed on the held-out partition."}
		case contracts.ModelEvaluationBlocked:
			view.Evaluation = FederatedStage{"blocked", "Held-out evaluation blocked", "The report could not decide the gates. This is not a pass."}
		default:
			view.Evaluation = FederatedStage{"fail", "Held-out evaluation failed", "At least one ML05 gate failed on the held-out partition."}
		}
		names := make([]string, 0, len(e.Metrics))
		for name := range e.Metrics {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			m := e.Metrics[name]
			view.Metrics = append(view.Metrics, FederatedMetricRow{Name: name, Point: formatMetric(m.Point), Lower: formatMetric(m.Lower), Upper: formatMetric(m.Upper)})
		}
		if e.Metrics == nil {
			view.Evaluation.Explanation += " The report was too incomplete to read metrics; none are shown."
		}
	}

	switch {
	case !succeeded:
		view.Promotion = FederatedStage{"none", "No promotion", "Nothing from this round can become the active model."}
	case s.Promotion == nil:
		view.Promotion = FederatedStage{"undecided", "Not promoted", "No promotion decision is recorded. The active model is unchanged."}
	default:
		p := s.Promotion
		view.PromotionReasons, view.DecidedAt, view.DecidedBy = p.Reasons, formatConsoleTime(p.DecidedAt), p.DecidedBy.Subject
		if p.Baseline != nil {
			view.Baseline = p.Baseline.ModelVersion
		}
		for _, c := range p.Checks {
			view.PromotionChecks = append(view.PromotionChecks, FederatedCheckRow{Gate: c.GateID, Metric: c.Metric,
				Candidate: formatMetric(c.Candidate), Active: formatMetric(c.Active), Status: c.Status})
		}
		if p.Outcome == contracts.ModelPromotionPromoted {
			view.Promotion = FederatedStage{"promoted", "Promoted to active", "A recorded promotion made this candidate the active model."}
		} else {
			view.Promotion = FederatedStage{"rejected", "Candidate rejected", "The promotion decision rejected this candidate. The active model is unchanged."}
		}
	}

	switch {
	case !succeeded:
		view.Artifact = FederatedStage{"none", "No candidate artifact", ""}
	case admin:
		view.Artifact = FederatedStage{"available", "Candidate artifact", "Download requires an administrator session."}
		view.ArtifactURL = "/console/api/models/" + url.PathEscape(view.CandidateModelVersion) + "/artifact"
	default:
		view.Artifact = FederatedStage{"denied", "Artifact access denied", "Only administrators can download model artifacts. The digest above identifies the candidate."}
	}

	switch {
	case view.Promotion.State == "promoted":
		view.Outcome = FederatedStage{"promoted", "Promoted", "The round's candidate passed held-out evaluation and was promoted."}
	case view.Promotion.State == "rejected":
		view.Outcome = FederatedStage{"rejected", "Candidate rejected", "The round produced a candidate, but it was not promoted."}
	case view.Aggregation.State == "failed":
		view.Outcome = FederatedStage{"failed", "Round failed", view.Aggregation.Explanation}
	case succeeded:
		view.Outcome = FederatedStage{"candidate", "Candidate not promoted", "The round produced a candidate. It is not active and no promotion is recorded."}
	case status == federated.RoundOpen:
		view.Outcome = FederatedStage{"open", "In progress", "Participants can still be admitted and submit updates."}
	default:
		view.Outcome = FederatedStage{"not-run", "Awaiting aggregation", view.Aggregation.Explanation}
	}
}

func aggregationFailure(reason string, min uint32) string {
	switch reason {
	case "no_updates":
		return "The round ended with no accepted updates."
	case "insufficient_participants":
		return fmt.Sprintf("Fewer accepted updates than the round's minimum of %d participants.", min)
	case "cancelled":
		return "The round was cancelled before aggregation."
	case "":
		return "The aggregation failed without a recorded reason."
	}
	return "The aggregation failed: " + reason + "."
}
