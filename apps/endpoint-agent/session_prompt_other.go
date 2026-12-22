//go:build !linux

package main

import "context"

// Windows uses Show-PeripheralSurvey.ps1 for its prompts.
func runSessionPrompt(context.Context) {}
