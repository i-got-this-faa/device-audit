//go:build !unix

package main

func runInstallCommand([]string) (bool, error) { return false, nil }
