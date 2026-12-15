package contracts

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strconv"
	"testing"
)

func bootstrapReader(version string) interface{ Validate() error } {
	switch version {
	case InstallerTokenRequestV1Version:
		return &InstallerTokenRequestV1{}
	case InstallerTokenRequestV2Version:
		return &InstallerTokenRequestV2{}
	case BootstrapTokenRequestV1Version:
		return &BootstrapTokenRequestV1{}
	case BootstrapTokenV1Version:
		return &BootstrapTokenV1{}
	case EnrollmentStartV1Version:
		return &EnrollmentStartV1{}
	case EnrollmentChallengeV1Version:
		return &EnrollmentChallengeV1{}
	case EnrollmentAdmissionV1Version:
		return &EnrollmentAdmissionV1{}
	case EnrollmentAcceptedV1Version:
		return &EnrollmentAcceptedV1{}
	case EnrollmentErrorV1Version:
		return &EnrollmentErrorV1{}
	default:
		panic(fmt.Sprintf("unknown bootstrap fixture version %q", version))
	}
}

func TestBootstrapV1GoldenVectors(t *testing.T) {
	data, err := os.ReadFile("fixtures/bootstrap/v1-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalogue struct {
		Vectors []struct {
			Name           string          `json:"name"`
			Message        json.RawMessage `json:"message"`
			ContractValid  bool            `json:"contract_valid"`
			CanonicalHex   string          `json:"canonical_hex"`
			SignatureValid bool            `json:"signature_valid"`
		}
	}
	if err := json.Unmarshal(data, &catalogue); err != nil {
		t.Fatal(err)
	}
	for _, vector := range catalogue.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			var version struct {
				SchemaVersion string `json:"schema_version"`
			}
			if err := json.Unmarshal(vector.Message, &version); err != nil {
				t.Fatal(err)
			}
			reader := bootstrapReader(version.SchemaVersion)
			err := json.Unmarshal(vector.Message, reader)
			if err == nil {
				err = reader.Validate()
			}
			if (err == nil) != vector.ContractValid {
				t.Fatalf("valid=%v want=%v: %v", err == nil, vector.ContractValid, err)
			}
			if !vector.ContractValid {
				return
			}
			if request, ok := reader.(*InstallerTokenRequestV2); ok {
				if _, err := request.VerifiedSigningKeyID(); (err == nil) != vector.SignatureValid {
					t.Fatalf("installer proof valid=%v: %v", err == nil, err)
				}
			}
			if admission, ok := reader.(*EnrollmentAdmissionV1); ok {
				canonical, err := admission.SigningBytes()
				if err != nil || hex.EncodeToString(canonical) != vector.CanonicalHex {
					t.Fatalf("signing bytes differ: %x %v", canonical, err)
				}
				key, _ := hex.DecodeString(admission.Enrollment.PublicKey)
				if err := admission.VerifySignature(ed25519.PublicKey(key)); (err == nil) != vector.SignatureValid {
					t.Fatalf("signature valid=%v: %v", err == nil, err)
				}
			}
		})
	}
}

func TestBootstrapStrictDecoding(t *testing.T) {
	for _, wire := range []string{
		`{"schema_version":"device-audit.bootstrap-token-request.v1","device_id":"a","device_id":"b"}`,
		`{"schema_version":"device-audit.bootstrap-token-request.v1","device_id":null}`,
		`{"schema_version":"device-audit.bootstrap-token-request.v1","Device_ID":"a"}`,
		`{"schema_version":"device-audit.bootstrap-token-request.v1","device_id":"a","extra":true}`,
		`{"schema_version":"device-audit.bootstrap-token-request.v1","device_id":"a"}{}`,
	} {
		var value BootstrapTokenRequestV1
		if err := json.Unmarshal([]byte(wire), &value); err == nil {
			t.Fatalf("accepted invalid wire: %s", wire)
		}
	}
}

func TestEnrollmentErrorSchemaMatchesValidator(t *testing.T) {
	fset := token.NewFileSet()
	consts := map[string]string{}
	for _, name := range []string{"envelopes_v1.go", "enrollment_installer_v1.go", "bootstrap_v1.go"} {
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, id := range vs.Names {
					if i >= len(vs.Values) {
						continue
					}
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if val, err := strconv.Unquote(lit.Value); err == nil {
							consts[id.Name] = val
						}
					}
				}
			}
		}
	}
	f, err := parser.ParseFile(fset, "bootstrap_v1.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	validatorReasons := map[string]bool{}
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "Validate" || fn.Recv == nil || len(fn.Recv.List) != 1 {
			continue
		}
		if recv, ok := fn.Recv.List[0].Type.(*ast.Ident); !ok || recv.Name != "EnrollmentErrorV1" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			cc, ok := n.(*ast.CaseClause)
			if !ok {
				return true
			}
			for _, expr := range cc.List {
				switch e := expr.(type) {
				case *ast.Ident:
					validatorReasons[consts[e.Name]] = true
				case *ast.BasicLit:
					if e.Kind == token.STRING {
						if v, err := strconv.Unquote(e.Value); err == nil {
							validatorReasons[v] = true
						}
					}
				}
			}
			return true
		})
	}
	raw, err := os.ReadFile("bootstrap-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		OneOf []struct {
			Properties struct {
				SchemaVersion struct {
					Const string `json:"const"`
				} `json:"schema_version"`
				Reason struct {
					Enum []string `json:"enum"`
				} `json:"reason"`
			} `json:"properties"`
		} `json:"oneOf"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &schema); err != nil {
		t.Fatal(err)
	}
	schemaReasons := map[string]bool{}
	for _, item := range schema.OneOf {
		if item.Properties.SchemaVersion.Const == EnrollmentErrorV1Version {
			for _, r := range item.Properties.Reason.Enum {
				schemaReasons[r] = true
			}
		}
	}
	var onlyValidator, onlySchema []string
	for r := range validatorReasons {
		if !schemaReasons[r] {
			onlyValidator = append(onlyValidator, r)
		}
	}
	for r := range schemaReasons {
		if !validatorReasons[r] {
			onlySchema = append(onlySchema, r)
		}
	}
	sort.Strings(onlyValidator)
	sort.Strings(onlySchema)
	if len(onlyValidator) > 0 || len(onlySchema) > 0 {
		t.Fatalf("EnrollmentErrorV1 validator vs schema mismatch: onlyValidator=%v onlySchema=%v", onlyValidator, onlySchema)
	}
}
