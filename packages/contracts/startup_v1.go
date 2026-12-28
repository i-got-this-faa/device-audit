package contracts

import (
	"errors"
	"time"
)

const StartupV1Version = "device-audit.startup.v1"

type StartupV1 struct {
	SchemaVersion string    `json:"schema_version"`
	StartedAt     time.Time `json:"started_at"`
	DurationMS    *int64    `json:"duration_ms"`
	Restart       string    `json:"restart"`
}

func (s *StartupV1) UnmarshalJSON(data []byte) error {
	type wire StartupV1
	return decodeEnvelopeJSON(data, (*wire)(s), []string{"schema_version", "started_at", "duration_ms", "restart"}, "duration_ms")
}

func (s StartupV1) Validate(collected time.Time) error {
	_, offset := s.StartedAt.Zone()
	if s.SchemaVersion != StartupV1Version || s.StartedAt.IsZero() || offset != 0 || s.StartedAt.After(collected) ||
		s.DurationMS != nil && (*s.DurationMS <= 0 || *s.DurationMS > 86400000) ||
		s.Restart != "unclean" && s.Restart != "unknown" {
		return errors.New("invalid Windows startup observation")
	}
	return nil
}
