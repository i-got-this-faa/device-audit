package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"slices"
)

const (
	controllerCapabilitiesFile     = "controller-capabilities.json"
	controllerCapabilitiesTempFile = "controller-capabilities.json.tmp"
	controllerCapabilitiesVersion  = "device-audit.controller-capabilities.v1"
)

type controllerCapabilitiesState struct {
	SchemaVersion string   `json:"schema_version"`
	Capabilities  []string `json:"capabilities"`
}

func normalizeCapabilities(caps []string) []string {
	var out []string
	for _, c := range caps {
		if c != "" && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	slices.Sort(out)
	if out == nil {
		out = []string{}
	}
	return out
}

// saveControllerCapabilities persists the last controller-advertised
// capabilities in state_dir. Callers must invoke this only from TLS-verified
// enrollment responses or signature-verified mesh evidence acknowledgements.
func (s *identityStore) saveControllerCapabilities(caps []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	normalized := normalizeCapabilities(caps)
	if len(normalized) == 0 {
		// Avoid creating a file when talking to a pre-capability controller;
		// only overwrite if a previous capabilities file already exists.
		if _, err := s.root.Lstat(controllerCapabilitiesFile); errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	data, err := json.Marshal(controllerCapabilitiesState{
		SchemaVersion: controllerCapabilitiesVersion,
		Capabilities:  normalized,
	})
	if err != nil {
		return err
	}
	return s.replace(controllerCapabilitiesFile, controllerCapabilitiesTempFile, data)
}

// hasControllerCapability reports whether the controller previously advertised
// capability. Missing, unreadable, or malformed state fails safe to false so
// upgraded endpoints never send additive fields to older strict controllers.
func (s *identityStore) hasControllerCapability(capability string) bool {
	if capability == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := s.read(controllerCapabilitiesFile)
	if err != nil {
		return false
	}
	var state controllerCapabilitiesState
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&state) != nil || decoder.More() {
		return false
	}
	if state.SchemaVersion != controllerCapabilitiesVersion {
		return false
	}
	return slices.Contains(state.Capabilities, capability)
}
