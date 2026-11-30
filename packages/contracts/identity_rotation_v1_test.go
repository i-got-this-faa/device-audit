package contracts

import (
	"encoding/json"
	"os"
	"testing"
)

func TestIdentityRotationV1Vectors(t *testing.T) {
	data, err := os.ReadFile("fixtures/identity-rotation/v1-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalogue struct {
		Vectors []struct {
			Name    string
			Payload json.RawMessage
			Valid   bool
		}
	}
	if err := json.Unmarshal(data, &catalogue); err != nil {
		t.Fatal(err)
	}
	if len(catalogue.Vectors) == 0 {
		t.Fatal("no identity rotation vectors")
	}
	for _, v := range catalogue.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			var version struct {
				SchemaVersion string `json:"schema_version"`
			}
			if err := json.Unmarshal(v.Payload, &version); err != nil {
				t.Fatal(err)
			}
			var value interface{ Validate() error }
			switch version.SchemaVersion {
			case SigningRotationV1Version:
				value = &SigningRotationV1{}
			case NetworkRotationStartV1Version:
				value = &NetworkRotationStartV1{}
			case NetworkRotationV1Version:
				value = &NetworkRotationV1{}
			case NetworkRotationChallengeV1Version:
				value = &NetworkRotationChallengeV1{}
			case IdentityRotationReceiptV1Version:
				value = &IdentityRotationReceiptV1{}
			default:
				t.Fatalf("unknown schema %s", version.SchemaVersion)
			}
			err := json.Unmarshal(v.Payload, value)
			if err == nil {
				err = value.Validate()
			}
			if (err == nil) != v.Valid {
				t.Fatalf("valid=%v err=%v", v.Valid, err)
			}
		})
	}
}
