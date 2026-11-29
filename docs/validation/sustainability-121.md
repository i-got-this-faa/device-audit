# LIF02 sustainability carbon and e-waste assessment, 29 November 2026

Record for [issue #121](https://github.com/i-got-this-faa/device-audit/issues/121).
The methodology is recorded in
[sustainability-v1.md](../../packages/contracts/sustainability-v1.md).

**Result:** the controller computes `device-sustainability.v1` carbon and
e-waste outputs with explicit units and bounds, but only from an
operator-supplied factor set. Hand-calculated cases reproduce the outputs
within the declared tolerance (1e-9 relative). Missing factors or inputs, and
incompatible methodology versions, give `insufficient_evidence` with null
outputs. **No published factor set is recorded**, so no real-world saving has
been computed or is claimed.

## Acceptance

| Item | Evidence |
| --- | --- |
| Recorded methodology with attributable factors, explicit units and uncertainty | `sustainability-v1.md`. Each factor has a fixed kind and unit, a low/point/high range and a required source. The factor set's SHA-256 and version appear in every assessment, along with the factors used |
| Hand-calculated complete cases within tolerance | `TestSustainabilityHandCalculatedCases`: repair, upgrade, retain and replace against the synthetic fixture. Each expected value is worked in the test's comments, and the lifecycle v2 projection passes `LifecycleV2.Validate` |
| Missing factors and incompatible versions give null or `insufficient_evidence` | `TestSustainabilityMissingFactorsAndMethodologyYieldInsufficientEvidence`: no factor set; request or set methodology v2; unknown device class, part or grid; no part, horizon or energy; zero baseline carbon. Every output and the projection is null |
| No invented savings | `TestSustainabilityAssessmentValidateRejectsInventedOutputs`: inflated savings, a score not following from carbon, outputs beside `insufficient_evidence`, complete without a factor set, unordered intervals |
| Refusals | `TestSustainabilityRefusesMalformedInputsAndFactorSets`: negative energy, zero or NaN horizon, unknown action, malformed tokens; factor sets with a wrong unit, an unordered or negative range, a missing source, an unknown kind, a wrong subject, a duplicate, an unknown or null field, trailing data, or the wrong schema. `TestLoadSustainabilityFactorsRefusesBadFiles`: startup refuses a bad file |
| Controller route (PostgreSQL) | `TestSustainabilityAssessmentRoute`: no factor set gives `factor_set_missing`; anonymous 401, viewer 403, path/body mismatch, query, unknown field and negative input 400, unknown device 404; complete with the factor set's digest; v2 methodology `insufficient_evidence`; nothing stored |

Run on 29 November 2026, Linux amd64, Go 1.27.1, PostgreSQL 16:
`make check` and `make cross-build`.

## Not done

- No published or attributed factor dataset is recorded. Choosing one (and its
  licence) is an operator decision; the synthetic fixture is for tests only.
- The bounds are conservative interval arithmetic, not a confidence interval.
  Baseline and scenario share the grid factor, so the true range is narrower.
- Lifecycle recommendations (LIF01 #46) still report
  `sustainability_not_assessed`. Embedding an assessment needs new fields in
  the recommendation request contract.
- The contract changes ship in this PR rather than in a separate contract PR.
  They are additive: new types, no change to existing wire shapes.
- There is no console page for assessments, and no fleet or batch aggregation
  (FLEET01 #71).
