package lifecycle

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/i-got-this-faa/device-audit/packages/contracts"
)

// ComponentCohortDeviceInput describes one in-scope device's durable inventory
// snapshot observed at or before the cohort window end.
type ComponentCohortDeviceInput struct {
	DeviceID          string
	HasInventory      bool
	Inventory         contracts.InventoryV2
	InventoryRevision uint64
	ObservedAt        time.Time
	SampleDays        []time.Time
}

// ComponentFailureObservation represents a single raw failure or diagnostic
// completion record tied to a device within either the baseline or current
// evaluation window.
type ComponentFailureObservation struct {
	DeviceID        string
	Window          string
	ObservedAt      time.Time
	SourceKind      string
	SourceReference string
	EvidenceSHA256  string
	ComponentID     string
	ComponentType   string
	ManifestID      string
	AssignmentID    string
	PredictionID    string
	IsFailedProbe   bool
}

// ComponentCohortInput collects explicit request bounds, durable per-device
// inventory snapshots for each window, and raw failure observations.
type ComponentCohortInput struct {
	Request         contracts.ComponentCohortsRequestV1
	GeneratedAt     time.Time
	Devices         []ComponentCohortDeviceInput
	BaselineDevices []ComponentCohortDeviceInput
	Observations    []ComponentFailureObservation
}

type cohortKey struct {
	groupID        string
	segmentID      string
	componentType  string
	componentModel string
}

type cohortBucket struct {
	key            cohortKey
	curDevices     map[string]struct{}
	curInstances   int
	curAffected    map[string]struct{}
	curDedup       int
	curDupRemoved  int
	baseDevices    map[string]struct{}
	baseAffected   map[string]struct{}
	baseDedup      int
	baseDupRemoved int
	evidence       []contracts.ComponentCohortFailureEvidenceV1
}

type resolvedWindowDevice struct {
	input         ComponentCohortDeviceInput
	eligible      bool
	groupID       string
	segmentID     string
	byID          map[string]contracts.ComponentV2
	byType        map[string][]contracts.ComponentV2
	filteredScope bool
}

type dedupKey struct {
	window      string
	deviceID    string
	componentID string
	sha256Lower string
}

// AggregateComponentCohorts deterministically groups deduplicated failure
// reports across devices by durable component metadata and optional group or
// network segment boundaries.
func AggregateComponentCohorts(in ComponentCohortInput) (contracts.ComponentCohortsV1, error) {
	if err := in.Request.Validate(); err != nil {
		return contracts.ComponentCohortsV1{}, fmt.Errorf("invalid cohort request: %w", err)
	}
	if in.GeneratedAt.IsZero() {
		return contracts.ComponentCohortsV1{}, errors.New("generated_at is required")
	}
	if in.GeneratedAt.Before(in.Request.WindowEnd) {
		return contracts.ComponentCohortsV1{}, errors.New("generated_at cannot precede window_end")
	}

	groupBy := in.Request.EffectiveGroupBy()
	minDevices := in.Request.EffectiveMinCohortDevices()
	hasBaseline := in.Request.BaselineWindowStart != nil && in.Request.BaselineWindowEnd != nil

	var requestedDevices map[string]struct{}
	if len(in.Request.DeviceIDs) > 0 {
		requestedDevices = make(map[string]struct{}, len(in.Request.DeviceIDs))
		for _, id := range in.Request.DeviceIDs {
			requestedDevices[id] = struct{}{}
		}
	}

	var denoms contracts.ComponentCohortDenominatorsV1
	reasonSet := make(map[string]struct{})
	addReason := func(r string) {
		reasonSet[r] = struct{}{}
	}

	currentByDevice := make(map[string]*resolvedWindowDevice, len(in.Devices))
	seenCurrent := make(map[string]struct{}, len(in.Devices))
	buckets := make(map[cohortKey]*cohortBucket)
	getBucket := func(k cohortKey) *cohortBucket {
		if b, ok := buckets[k]; ok {
			return b
		}
		b := &cohortBucket{
			key:          k,
			curDevices:   make(map[string]struct{}),
			curAffected:  make(map[string]struct{}),
			baseDevices:  make(map[string]struct{}),
			baseAffected: make(map[string]struct{}),
		}
		buckets[k] = b
		return b
	}

	for _, dev := range in.Devices {
		if dev.DeviceID == "" {
			return contracts.ComponentCohortsV1{}, errors.New("device input missing device_id")
		}
		if _, dup := seenCurrent[dev.DeviceID]; dup {
			return contracts.ComponentCohortsV1{}, fmt.Errorf("duplicate current device input %q", dev.DeviceID)
		}
		seenCurrent[dev.DeviceID] = struct{}{}
		if requestedDevices != nil {
			if _, ok := requestedDevices[dev.DeviceID]; !ok {
				continue
			}
		}

		res := resolveDeviceInventory(dev, in.Request, groupBy)
		if !res.filteredScope {
			continue
		}
		currentByDevice[dev.DeviceID] = res
		denoms.EnrolledDevicesInScope++
		if !dev.HasInventory {
			denoms.MissingInventoryDevices++
			addReason(contracts.MissingMetadataReasonNoInventory)
			continue
		}
		denoms.InventoriedDevicesInScope++
		if !res.eligible {
			if groupBy == contracts.ComponentCohortGroupByGroupAndComponent && res.groupID == "" {
				denoms.MissingGroupDevices++
				addReason(contracts.MissingMetadataReasonMissingGroup)
			}
			if groupBy == contracts.ComponentCohortGroupBySegmentAndComponent && res.segmentID == "" {
				denoms.MissingNetworkSegmentDevices++
				addReason(contracts.MissingMetadataReasonMissingSegment)
			}
			continue
		}

		hasModelledComponent := false
		for _, comp := range dev.Inventory.Components {
			if in.Request.ComponentType != "" && comp.Type != in.Request.ComponentType {
				continue
			}
			if strings.TrimSpace(comp.Model) == "" {
				denoms.ComponentsWithoutModelCount++
				addReason(contracts.MissingMetadataReasonMissingModel)
				continue
			}
			hasModelledComponent = true
			k := makeCohortKey(groupBy, res.groupID, res.segmentID, comp.Type, comp.Model)
			b := getBucket(k)
			b.curDevices[dev.DeviceID] = struct{}{}
			b.curInstances++
		}
		if hasModelledComponent || in.Request.ComponentType != "" {
			denoms.EligibleDevicesInScope++
		}
	}

	baselineByDevice := make(map[string]*resolvedWindowDevice, len(in.BaselineDevices))
	if hasBaseline {
		seenBase := make(map[string]struct{}, len(in.BaselineDevices))
		for _, dev := range in.BaselineDevices {
			if dev.DeviceID == "" {
				return contracts.ComponentCohortsV1{}, errors.New("baseline device input missing device_id")
			}
			if _, dup := seenBase[dev.DeviceID]; dup {
				return contracts.ComponentCohortsV1{}, fmt.Errorf("duplicate baseline device input %q", dev.DeviceID)
			}
			seenBase[dev.DeviceID] = struct{}{}
			if requestedDevices != nil {
				if _, ok := requestedDevices[dev.DeviceID]; !ok {
					continue
				}
			}
			res := resolveDeviceInventory(dev, in.Request, groupBy)
			if !res.filteredScope {
				continue
			}
			baselineByDevice[dev.DeviceID] = res
			if !dev.HasInventory || !res.eligible {
				continue
			}
			for _, comp := range dev.Inventory.Components {
				if in.Request.ComponentType != "" && comp.Type != in.Request.ComponentType {
					continue
				}
				if strings.TrimSpace(comp.Model) == "" {
					continue
				}
				k := makeCohortKey(groupBy, res.groupID, res.segmentID, comp.Type, comp.Model)
				b := getBucket(k)
				b.baseDevices[dev.DeviceID] = struct{}{}
			}
		}
	}

	sortedObs := append([]ComponentFailureObservation(nil), in.Observations...)
	sort.Slice(sortedObs, func(i, j int) bool {
		if !sortedObs[i].ObservedAt.Equal(sortedObs[j].ObservedAt) {
			return sortedObs[i].ObservedAt.Before(sortedObs[j].ObservedAt)
		}
		if sortedObs[i].DeviceID != sortedObs[j].DeviceID {
			return sortedObs[i].DeviceID < sortedObs[j].DeviceID
		}
		if sortedObs[i].SourceKind != sortedObs[j].SourceKind {
			return sortedObs[i].SourceKind < sortedObs[j].SourceKind
		}
		if sortedObs[i].SourceReference != sortedObs[j].SourceReference {
			return sortedObs[i].SourceReference < sortedObs[j].SourceReference
		}
		return strings.ToLower(sortedObs[i].EvidenceSHA256) < strings.ToLower(sortedObs[j].EvidenceSHA256)
	})

	dedupIndex := make(map[dedupKey]*contracts.ComponentCohortFailureEvidenceV1)
	bucketEvidenceMap := make(map[cohortKey][]dedupKey)
	digestComponentCheck := make(map[string]string) // window|device|sha256 -> componentID

	for _, obs := range sortedObs {
		if obs.DeviceID == "" {
			return contracts.ComponentCohortsV1{}, errors.New("observation missing device_id")
		}
		if requestedDevices != nil {
			if _, ok := requestedDevices[obs.DeviceID]; !ok {
				continue
			}
		}
		switch obs.Window {
		case contracts.ComponentCohortWindowCurrent:
			if obs.ObservedAt.Before(in.Request.WindowStart) || !obs.ObservedAt.Before(in.Request.WindowEnd) {
				return contracts.ComponentCohortsV1{}, fmt.Errorf("current observation for %s at %s falls outside [window_start, window_end)", obs.DeviceID, obs.ObservedAt.Format(time.RFC3339))
			}
		case contracts.ComponentCohortWindowBaseline:
			if !hasBaseline {
				return contracts.ComponentCohortsV1{}, errors.New("baseline observation supplied without baseline window")
			}
			if obs.ObservedAt.Before(*in.Request.BaselineWindowStart) || !obs.ObservedAt.Before(*in.Request.BaselineWindowEnd) {
				return contracts.ComponentCohortsV1{}, fmt.Errorf("baseline observation for %s at %s falls outside baseline window", obs.DeviceID, obs.ObservedAt.Format(time.RFC3339))
			}
		default:
			return contracts.ComponentCohortsV1{}, fmt.Errorf("invalid observation window %q", obs.Window)
		}
		if obs.IsFailedProbe {
			if in.Request.ComponentType != "" && obs.ComponentType != "" && obs.ComponentType != in.Request.ComponentType {
				continue
			}
			denoms.FailedDiagnosticProbesExcluded++
			addReason(contracts.MissingMetadataReasonFailedProbe)
			continue
		}

		var res *resolvedWindowDevice
		if obs.Window == contracts.ComponentCohortWindowCurrent {
			res = currentByDevice[obs.DeviceID]
		} else {
			res = baselineByDevice[obs.DeviceID]
		}
		if res == nil {
			// Outside explicit group/segment filter scope (or unenrolled).
			continue
		}

		incrementRaw := func() {
			if obs.Window == contracts.ComponentCohortWindowCurrent {
				denoms.CurrentFailureReportsRaw++
			} else {
				denoms.BaselineFailureReportsRaw++
			}
		}

		if !res.input.HasInventory {
			if in.Request.ComponentType != "" && obs.ComponentType != "" && obs.ComponentType != in.Request.ComponentType {
				continue
			}
			incrementRaw()
			denoms.MissingComponentMetadataReports++
			addReason(contracts.MissingMetadataReasonNoInventory)
			continue
		}
		if !res.eligible {
			if in.Request.ComponentType != "" && obs.ComponentType != "" && obs.ComponentType != in.Request.ComponentType {
				continue
			}
			incrementRaw()
			denoms.MissingComponentMetadataReports++
			continue
		}

		comp, ok, reason := matchObservationComponent(res, obs)
		if !ok {
			if in.Request.ComponentType != "" && obs.ComponentType != "" && obs.ComponentType != in.Request.ComponentType {
				continue
			}
			incrementRaw()
			switch reason {
			case contracts.MissingMetadataReasonUnmatchedComponent:
				denoms.UnmatchedComponentReports++
			case contracts.MissingMetadataReasonAmbiguousComponent:
				denoms.AmbiguousComponentReports++
			default:
				denoms.MissingComponentMetadataReports++
			}
			addReason(reason)
			continue
		}
		if in.Request.ComponentType != "" && comp.Type != in.Request.ComponentType {
			continue
		}
		incrementRaw()

		if strings.TrimSpace(comp.Model) == "" {
			denoms.MissingModelReports++
			addReason(contracts.MissingMetadataReasonMissingModel)
			continue
		}

		shaLower := strings.ToLower(strings.TrimSpace(obs.EvidenceSHA256))
		if len(shaLower) != 64 {
			return contracts.ComponentCohortsV1{}, fmt.Errorf("observation for %s (%s) missing valid evidence_sha256", obs.DeviceID, obs.SourceReference)
		}

		conflictKey := obs.Window + "|" + obs.DeviceID + "|" + shaLower
		if prevComp, exists := digestComponentCheck[conflictKey]; exists && prevComp != comp.ID {
			return contracts.ComponentCohortsV1{}, fmt.Errorf("evidence digest %s on device %s conflicts between components %q and %q", shaLower, obs.DeviceID, prevComp, comp.ID)
		}
		digestComponentCheck[conflictKey] = comp.ID

		k := makeCohortKey(groupBy, res.groupID, res.segmentID, comp.Type, comp.Model)
		b := getBucket(k)
		dk := dedupKey{
			window:      obs.Window,
			deviceID:    obs.DeviceID,
			componentID: comp.ID,
			sha256Lower: shaLower,
		}
		if existing, dup := dedupIndex[dk]; dup {
			existing.DuplicateReportCount++
			if existing.ManifestID == "" && obs.ManifestID != "" {
				existing.ManifestID = obs.ManifestID
			}
			if existing.AssignmentID == "" && obs.AssignmentID != "" {
				existing.AssignmentID = obs.AssignmentID
			}
			if existing.PredictionID == "" && obs.PredictionID != "" {
				existing.PredictionID = obs.PredictionID
			}
			if obs.Window == contracts.ComponentCohortWindowCurrent {
				denoms.CurrentDuplicateReportsRemoved++
				b.curDupRemoved++
			} else {
				denoms.BaselineDuplicateReportsRemoved++
				b.baseDupRemoved++
			}
			continue
		}

		ev := contracts.ComponentCohortFailureEvidenceV1{
			EvidenceID:        makeDeterministicEvidenceID(dk),
			DeviceID:          obs.DeviceID,
			ComponentID:       comp.ID,
			InventoryRevision: res.input.InventoryRevision,
			GroupID:           res.groupID,
			NetworkSegmentID:  res.segmentID,
			Window:            obs.Window,
			ObservedAt:        obs.ObservedAt.UTC(),
			SourceKind:        obs.SourceKind,
			SourceReference:   obs.SourceReference,
			EvidenceSHA256:    shaLower,
			ManifestID:        obs.ManifestID,
			AssignmentID:      obs.AssignmentID,
			PredictionID:      obs.PredictionID,
		}
		if err := ev.Validate(); err != nil {
			return contracts.ComponentCohortsV1{}, fmt.Errorf("invalid evidence citation for device %s: %w", obs.DeviceID, err)
		}
		dedupIndex[dk] = &ev
		bucketEvidenceMap[k] = append(bucketEvidenceMap[k], dk)

		if obs.Window == contracts.ComponentCohortWindowCurrent {
			denoms.CurrentFailureReportsDeduplicated++
			b.curAffected[obs.DeviceID] = struct{}{}
			b.curDedup++
		} else {
			denoms.BaselineFailureReportsDeduplicated++
			b.baseAffected[obs.DeviceID] = struct{}{}
			b.baseDedup++
		}
	}

	if len(reasonSet) > 0 {
		denoms.UnattributedReasons = make([]string, 0, len(reasonSet))
		for r := range reasonSet {
			denoms.UnattributedReasons = append(denoms.UnattributedReasons, r)
		}
		sort.Strings(denoms.UnattributedReasons)
	}

	sortedKeys := make([]cohortKey, 0, len(buckets))
	for k := range buckets {
		sortedKeys = append(sortedKeys, k)
	}
	sort.Slice(sortedKeys, func(i, j int) bool {
		a, b := sortedKeys[i], sortedKeys[j]
		if a.groupID != b.groupID {
			return a.groupID < b.groupID
		}
		if a.segmentID != b.segmentID {
			return a.segmentID < b.segmentID
		}
		if a.componentType != b.componentType {
			return a.componentType < b.componentType
		}
		return a.componentModel < b.componentModel
	})

	cohorts := make([]contracts.ComponentCohortV1, 0, len(sortedKeys))
	completeCohorts := 0
	for _, k := range sortedKeys {
		b := buckets[k]
		dks := bucketEvidenceMap[k]
		evSlice := make([]contracts.ComponentCohortFailureEvidenceV1, 0, len(dks))
		for _, dk := range dks {
			evSlice = append(evSlice, *dedupIndex[dk])
		}

		curInvCount := len(b.curDevices)
		curAffCount := len(b.curAffected)
		instances := b.curInstances
		if instances < curInvCount {
			instances = curInvCount
		}

		cohort := contracts.ComponentCohortV1{
			CohortID:                       makeCohortID(groupBy, k),
			GroupBy:                        groupBy,
			GroupID:                        k.groupID,
			NetworkSegmentID:               k.segmentID,
			ComponentType:                  k.componentType,
			ComponentModel:                 k.componentModel,
			InventoriedDevices:             curInvCount,
			ComponentInstances:             instances,
			CurrentAffectedDevices:         curAffCount,
			CurrentDeduplicatedFailures:    b.curDedup,
			CurrentDuplicateReportsRemoved: b.curDupRemoved,
			Evidence:                       evSlice,
		}

		if hasBaseline {
			baseInv := len(b.baseDevices)
			baseAff := len(b.baseAffected)
			baseDedup := b.baseDedup
			baseDup := b.baseDupRemoved
			cohort.BaselineInventoriedDevices = &baseInv
			cohort.BaselineAffectedDevices = &baseAff
			cohort.BaselineDeduplicatedFailures = &baseDedup
			cohort.BaselineDuplicateReportsRemoved = &baseDup
		}

		var cohortReasons []string
		if curInvCount < minDevices || curInvCount == 0 {
			cohort.Status = contracts.ComponentCohortStatusInsufficientEvidence
			cohort.Classification = contracts.ComponentCohortClassInsufficientEvidence
			if curInvCount == 0 {
				cohortReasons = append(cohortReasons, "no currently inventoried devices carry this component model")
			} else {
				cohortReasons = append(cohortReasons, fmt.Sprintf("cohort has %d inventoried device(s), below min_cohort_devices=%d", curInvCount, minDevices))
			}
			if curAffCount == 1 {
				cohortReasons = append(cohortReasons, "single affected device does not establish a fleet trend")
			}
		} else {
			cohort.Status = contracts.ComponentCohortStatusComplete
			completeCohorts++
			curRate := (float64(curAffCount) / float64(curInvCount)) * 100.0
			cohort.CurrentFailureRatePercent = &curRate

			if hasBaseline {
				baseInv := *cohort.BaselineInventoriedDevices
				if baseInv >= minDevices && baseInv > 0 {
					baseRate := (float64(*cohort.BaselineAffectedDevices) / float64(baseInv)) * 100.0
					delta := curRate - baseRate
					cohort.BaselineFailureRatePercent = &baseRate
					cohort.ChangePercentagePoints = &delta
				} else {
					cohortReasons = append(cohortReasons, fmt.Sprintf("baseline cohort denominator %d is below min_cohort_devices=%d", baseInv, minDevices))
				}
			}

			switch {
			case curAffCount >= contracts.MinSharedFailureDevices:
				cohort.Classification = contracts.ComponentCohortClassSharedFailure
			case curAffCount == 1:
				cohort.Classification = contracts.ComponentCohortClassIsolatedIncident
				cohortReasons = append(cohortReasons, "single affected device classified as isolated_incident")
			case hasBaseline && *cohort.BaselineAffectedDevices > 0:
				cohort.Classification = contracts.ComponentCohortClassBaselineOnly
			default:
				cohort.Classification = contracts.ComponentCohortClassNoFailures
			}
		}
		cohort.Reasons = cohortReasons
		cohorts = append(cohorts, cohort)
	}

	reportStatus := contracts.ComponentCohortStatusComplete
	var reportReasons []string
	if len(cohorts) == 0 || completeCohorts == 0 {
		reportStatus = contracts.ComponentCohortStatusInsufficientEvidence
		if len(cohorts) == 0 {
			reportReasons = append(reportReasons, "no eligible inventoried components matched the requested scope")
		} else {
			reportReasons = append(reportReasons, "no cohort satisfied minimum device denominator requirements")
		}
		reportReasons = append(reportReasons, denoms.UnattributedReasons...)
	}

	report := contracts.ComponentCohortsV1{
		Schema:                   contracts.ComponentCohortsSchemaV1,
		GeneratedAt:              in.GeneratedAt.UTC(),
		PolicyVersion:            contracts.ComponentCohortsPolicyV1,
		Status:                   reportStatus,
		BaselineWindowStart:      in.Request.BaselineWindowStart,
		BaselineWindowEnd:        in.Request.BaselineWindowEnd,
		WindowStart:              in.Request.WindowStart,
		WindowEnd:                in.Request.WindowEnd,
		GroupBy:                  groupBy,
		MinCohortDevices:         minDevices,
		MinSharedAffectedDevices: contracts.MinSharedFailureDevices,
		Denominators:             denoms,
		Cohorts:                  cohorts,
		Reasons:                  reportReasons,
	}
	if err := report.Validate(); err != nil {
		return contracts.ComponentCohortsV1{}, fmt.Errorf("aggregated cohort report failed validation: %w", err)
	}
	return report, nil
}

func resolveDeviceInventory(dev ComponentCohortDeviceInput, req contracts.ComponentCohortsRequestV1, groupBy string) *resolvedWindowDevice {
	res := &resolvedWindowDevice{
		input: dev,
	}
	if !dev.HasInventory {
		// Un-inventoried devices can only enter scope if no inventory-derived
		// group/segment filter excludes them.
		res.filteredScope = req.GroupID == "" && req.NetworkSegmentID == ""
		return res
	}

	res.groupID = strings.TrimSpace(dev.Inventory.GroupID)
	res.segmentID = strings.TrimSpace(dev.Inventory.NetworkSegmentID)

	if req.GroupID != "" && res.groupID != req.GroupID {
		return res
	}
	if req.NetworkSegmentID != "" && res.segmentID != req.NetworkSegmentID {
		return res
	}
	res.filteredScope = true

	if groupBy == contracts.ComponentCohortGroupByGroupAndComponent && res.groupID == "" {
		return res
	}
	if groupBy == contracts.ComponentCohortGroupBySegmentAndComponent && res.segmentID == "" {
		return res
	}
	res.eligible = true
	res.byID = make(map[string]contracts.ComponentV2, len(dev.Inventory.Components))
	res.byType = make(map[string][]contracts.ComponentV2, len(dev.Inventory.Components))
	for _, comp := range dev.Inventory.Components {
		res.byID[comp.ID] = comp
		res.byType[comp.Type] = append(res.byType[comp.Type], comp)
	}
	return res
}

func matchObservationComponent(res *resolvedWindowDevice, obs ComponentFailureObservation) (contracts.ComponentV2, bool, string) {
	if compID := strings.TrimSpace(obs.ComponentID); compID != "" {
		comp, ok := res.byID[compID]
		if !ok {
			return contracts.ComponentV2{}, false, contracts.MissingMetadataReasonUnmatchedComponent
		}
		return comp, true, ""
	}
	if compType := strings.TrimSpace(obs.ComponentType); compType != "" {
		matches := res.byType[compType]
		switch len(matches) {
		case 0:
			return contracts.ComponentV2{}, false, contracts.MissingMetadataReasonUnmatchedComponent
		case 1:
			return matches[0], true, ""
		default:
			return contracts.ComponentV2{}, false, contracts.MissingMetadataReasonAmbiguousComponent
		}
	}
	return contracts.ComponentV2{}, false, contracts.MissingMetadataReasonMissingComponentID
}

func makeCohortKey(groupBy, groupID, segmentID, compType, compModel string) cohortKey {
	k := cohortKey{
		componentType:  compType,
		componentModel: compModel,
	}
	switch groupBy {
	case contracts.ComponentCohortGroupByGroupAndComponent:
		k.groupID = groupID
	case contracts.ComponentCohortGroupBySegmentAndComponent:
		k.segmentID = segmentID
	}
	return k
}

func makeCohortID(groupBy string, k cohortKey) string {
	switch groupBy {
	case contracts.ComponentCohortGroupByGroupAndComponent:
		return fmt.Sprintf("%s|%s|%s", k.groupID, k.componentType, k.componentModel)
	case contracts.ComponentCohortGroupBySegmentAndComponent:
		return fmt.Sprintf("%s|%s|%s", k.segmentID, k.componentType, k.componentModel)
	default:
		return fmt.Sprintf("%s|%s", k.componentType, k.componentModel)
	}
}

func makeDeterministicEvidenceID(k dedupKey) string {
	sum := sha256.Sum256([]byte(k.window + "\x00" + k.deviceID + "\x00" + k.componentID + "\x00" + k.sha256Lower))
	return "coh-" + hex.EncodeToString(sum[:16])
}
