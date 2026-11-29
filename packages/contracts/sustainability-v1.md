# Sustainability assessment v1, LIF02 #121

This document records methodology `device-sustainability.v1`. It compares one
device scenario (repair, upgrade, retain or replace) with replacing the device
now, and reports carbon and e-waste for both, the amounts avoided, and a
carbon score. Every number comes from a factor that the operator recorded with
a cited source. The controller ships no factors, and the only factor file in
the repository, `fixtures/sustainability/factors-synthetic.json`, is a
synthetic test fixture, not a published factor.

Go types are in `sustainability_v1.go`, the evaluator is
`packages/lifecycle/sustainability.go` and the route is in
`internal/controller/sustainability.go`.

## Factor set

`device-audit.sustainability-factors.v1` is loaded once at startup from
`--sustainability-factors-file`. A malformed set stops the controller. Its
SHA-256, over the exact file bytes, and its `factor_set_version` are echoed in
every assessment.

| Kind | Subject | Unit |
| --- | --- | --- |
| `device_embodied_carbon` | `device:<class>` | `kg_co2e_per_unit` |
| `device_mass` | `device:<class>` | `kg_per_unit` |
| `part_embodied_carbon` | `part:<category>` | `kg_co2e_per_unit` |
| `part_mass` | `part:<category>` | `kg_per_unit` |
| `grid_carbon_intensity` | `grid:<region>` | `kg_co2e_per_kwh` |

Every factor has `low <= point <= high`, all finite and nonnegative, and a
`source` citation of 8 to 512 bytes. Any other unit, a duplicate kind and
subject, an unknown field or a null value refuses the whole set
(`invalid_factor_set`). A set recorded for another methodology loads, but every
assessment against it is `methodology_incompatible`.

## Request

```
POST /console/api/devices/{id}/sustainability-assessments   (administrator)
```

`device-audit.sustainability-assessment-request.v1` must list every field.
`part_category`, `horizon_months`, `current_energy_kwh_per_year` and
`replacement_energy_kwh_per_year` may be null. The device must be enrolled
(otherwise 404), and the path device must equal `device_id`. A negative,
non-finite or out-of-range number (horizon in (0, 1200] months, energy in
[0, 1e6] kWh per year), an unknown action or a malformed token is refused with
400 `invalid_request`. A refused request never becomes missing evidence.
Nothing is stored.

## Calculation

The horizon in years is H = `horizon_months / 12` and the grid intensity is G.

| Scenario | Carbon (kg CO2e) | E-waste (kg) |
| --- | --- | --- |
| Baseline: replace now | device embodied + H × replacement energy × G | device mass |
| `retain` | H × current energy × G | 0 |
| `repair`, `upgrade` | part embodied + H × current energy × G | part mass |
| `replace` | the baseline | the baseline |

Then:

- avoided = baseline − scenario, for carbon and for e-waste
- score_percent = (1 − scenario carbon / baseline carbon) × 100, clamped to [0, 100]

The score measures carbon reduction only. It is not an overall environmental
rating. A negative avoided quantity means the scenario emits or discards more
than replacement does, and is kept.

**Uncertainty.** Each quantity is an interval `{low, point, high}`. Every term
grows with its factor, so a scenario's low uses every factor's low value and
its high every high value. Energy inputs are point values. Avoided bounds are
`baseline.low − scenario.high` and `baseline.high − scenario.low`. Score
bounds use the same pairing. These bounds treat the baseline and the scenario
as independent, even though they share the grid factor. They are therefore
conservative ranges, not confidence intervals. For `replace`, the scenario is
the baseline, so everything avoided is exactly 0.

**Tolerance.** A hand calculation and the evaluator must agree within
`|actual − expected| <= 1e-9 × max(1, |expected|)`.
`SustainabilityAssessmentV1.Validate` rechecks avoided amounts and the score
against the stated baseline and scenario with this tolerance.

## Insufficient evidence

Any of these reasons gives `status: insufficient_evidence`. All outputs are
then null, and `reasons` is sorted:

- `factor_set_missing`: no factor set is configured
- `methodology_incompatible`: the request or the factor set names another methodology
- `factor_missing:<kind>/<subject>`: a factor the scenario needs is absent (device and grid factors always; part factors for repair and upgrade)
- `part_category_missing`: a repair or upgrade without a part category
- `horizon_missing`
- `energy_missing`: no replacement energy, or no current energy for anything but replace
- `baseline_carbon_not_positive`: the baseline carbon's lower bound is 0, so no score is defined

No default, interpolated or nearest factor is ever used.

## Lifecycle v2 projection

`SustainabilityAssessmentV1.LifecycleV2()` maps a complete assessment onto the
point fields of lifecycle v2 `carbon-reduction.v1`, which uses the same
replacement baseline. Lifecycle v2 has no uncertainty fields, so the bounds
are dropped. An incomplete assessment maps to `insufficient_evidence` with
null quantities. Lifecycle recommendations (LIF01 #46) do not call this yet
and still report `sustainability_not_assessed`, because their request names no
device class, grid region, horizon or energy.
