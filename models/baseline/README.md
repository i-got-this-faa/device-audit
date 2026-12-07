# ML02 logistic baseline

Decision for #33. One L2-regularized logistic regression is fit on the ML01
train partition and saved as an artifact plus a provenance record. The
hyperparameters in [`training-spec.json`](training-spec.json) were fixed before
the fit. They were not searched on validation or test.

The [ML06 report](../evaluation/results/logistic-baseline.backblaze-2013.v1.json)
records this artifact's held-out result against the ML05 gates. The artifact
is unsigned and remains ineligible for CT10 activation. The provenance
contains aggregate counts and digests.

## What is fit

`baseline.py` reads the pinned Backblaze 2013 archive through
`partitions.archive_days` and `training_features.training_vectors`. Feature
values come from `features.compute`. Incomplete vectors are excluded.
`model_input` is the only row a coefficient update can see.

The fit uses every train window. Positives are never subsampled. The declared
negative keep rate is 1/1, which is above the ML05 floor of 1/20. A spec that
selects `validation` or `test`, or a keep rate below that floor, is refused.
There is no function argument that chooses a held-out split. A held-out example
that still carries a feature vector raises `HeldOutPartition` before Newton
starts. A train label on a validation or test device is refused the same way.

Each feature is centered and scaled by the population mean and standard
deviation of the fit rows. A constant feature uses scale 1, so it stays zero
after centering. Class weights are `n / (2 n_class)`. The intercept is not
penalized. Fifteen Newton steps start at zero. The seed is recorded and is not
drawn from. Example order is anchor date, then device key.

Learned parameters are the intercept and six weights, plus the train-row mean
and scale stored in the artifact. `parameter_count` is 7: the intercept and the
weights. The moments are training state, not a federated update.

## Provenance

`backblaze-2013/provenance.json` records:

- dataset name, URL, byte size and SHA-256
- partition-policy digest, manifest digest, and the train, validation and test
  example-stream digests
- seed 33, with `optimizer_draws` 0
- feature version `hdd-smart-7d.v1` and the frozen feature names
- the training spec and its SHA-256
- fit-row counts and the seven parameter names
- artifact SHA-256
- rerun tolerance: `abs(actual - declared) <= 1e-8 + 1e-7 * abs(declared)`
- observed wall time, peak RSS and one logical processor

`claims` describe the training run and are all false: not evaluated, not endpoint-qualified, not Jev, not
publisher-signed, not on-chain, and not trained on synthetic rows.

## Reproduce

Python 3.12 or newer, standard library only. The archive is the pinned file
from the [ML01 decision](../datasets/backblaze-2013/README.md)
(`7f5a53e79b16e695b4b034955806bb3bb194534b169f6eca460dfd3dc48096fe`,
80,983,520 bytes). It is not committed.

```sh
PYTHONPATH=models/src python3 -m device_audit_models.baseline verify \
  --archive artifacts/data_2013.zip
```

`verify` trains again and compares the result with the committed artifact.
Exit 0 prints `PASS exact` when the bytes match, or `PASS within_tolerance`
when only the learned floats move and they stay inside the recorded tolerance.
Any other difference, including a different seed, spec, split digest or row
count, exits nonzero. `train` rewrites the two committed files; use it only
when the spec itself is being replaced and reviewed.

`make model-check` does not download the archive. It checks determinism, the
tolerance window, held-out refusal and the committed digests. The
`dataset-reproduction` CI job downloads the archive, verifies the ML01 manifest,
then runs `verify`. The host run that produced these files is recorded in
[the validation note](../../docs/validation/baseline-33.md). On that run `verify`
printed `PASS exact` for artifact
`e5cbc59e4bb6cebe348e7d3edfab1bbe998720ed27c3445f1409b7ecc7c3d3c8`.
That digest includes the L2 term in both the gradient and the Hessian. An earlier
artifact, `3589078fbd4d8a1e2e797677439679c7d15f22b822d0a76852e4fb4400b15e3a`,
added L2 only to the Hessian and was replaced.

## Root-cause analysis of ML06 gate failure (B-07) and calibrated candidate (#350)

`logistic-baseline.backblaze-2013.v1` passed discrimination (`roc_auc` lower
`0.820 >= 0.70`), all three false-positive-rate gates, event recall (`0.556`),
and median lead time (`7.0` days), but failed four ML05 gates:

1. **Calibration prior shift (`brier_skill = -92.18`, `O/E = 0.00517`)**:
   `class_weight: "balanced"` upweighted positive windows ~571x relative to
   negatives without subsequent probability calibration, shifting raw logits by
   `~+7.04` and inflating predicted probabilities ~193x above train prevalence
   (`0.000875`).
2. **Calibration slope overdispersion (`calibration_slope = 0.637 < 0.70`)**:
   L2-regularized balanced logits are wider than natural-prevalence log-odds,
   so intercept-only prior shifting is insufficient on its own; both slope and
   intercept require calibration.
3. **Average-precision lower CI (`-0.0153` vs `> 0.0`, point `+0.0460`)**:
   With 45 test failure events across 4,047 test devices, the linear 6-feature
   model already beat `smart_rule` on point AP (`0.1424` vs `0.0964`), while
   balanced weighting slightly distorted tail feature weights and widened
   bootstrap variance.

`training-spec-calibrated.json` (`ml02.logistic-calibrated.v1`, architecture
`logistic-calibrated.v1`) declares a pre-fit calibrated candidate before any
held-out evaluation: it adds deterministic train-only 5-fold device-grouped
out-of-fold Platt scaling (`platt_oof_device_grouped`, matching ML05
`procedure.calibration_fit_partition`) directly into the artifact JSON, mirrored
in `packages/health/logistic.go` within `1e-12` parity and zero additional
inference allocation.

### Evaluation hygiene and reproduction

`logistic-baseline.backblaze-2013.v1` consumed its single allowed ML05 test
evaluation (`models/evaluation/results/logistic-baseline.backblaze-2013.v1.json`)
and remains untouched as the historical failed baseline. Training and evaluating
the new pre-declared candidate `logistic-calibrated.backblaze-2013.v1` on the
pinned Backblaze 2013 archive requires the real archive (`data_2013.zip`) and
must never tune hyperparameters on `test`:

```sh
PYTHONPATH=models/src python3 -m device_audit_models.baseline train \
  --archive artifacts/data_2013.zip \
  --spec models/baseline/training-spec-calibrated.json \
  --artifact models/baseline/backblaze-2013/artifact-calibrated.json \
  --provenance models/baseline/backblaze-2013/provenance-calibrated.json

PYTHONPATH=models/src python3 -m device_audit_models.held_out \
  --archive artifacts/data_2013.zip \
  --artifact models/baseline/backblaze-2013/artifact-calibrated.json \
  --provenance models/baseline/backblaze-2013/provenance-calibrated.json
```
