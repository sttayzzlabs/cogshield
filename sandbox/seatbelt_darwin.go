package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type SeatbeltEngine struct {
	allowedReads   []string
	allowedWrites  []string
	allowedDomains []string
}

func NewSeatbeltEngine() SandboxEngine {
	return &SeatbeltEngine{}
}

func (s *SeatbeltEngine) RestrictProcess(allowedReads []string, allowedWrites []string, allowedDomains []string) error {
	s.allowedReads = allowedReads
	s.allowedWrites = allowedWrites
	s.allowedDomains = allowedDomains
	return nil
}

func (s *SeatbeltEngine) Execute(command []string) error {
	if len(command) == 0 {
		return fmt.Errorf("empty command")
	}

	homeDir, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("failed to detect user home directory: %w", err)
	}

	wd, err := os.Getwd()
	if err != nil {
		wd = filepath.Join(homeDir, "workspace")
	}

	// Create a temporary file to store the Seatbelt Scheme profile
	tempFile, err := os.CreateTemp("", "cogshield_*.sb")
	if err != nil {
		return fmt.Errorf("failed to create temporary profile file: %w", err)
	}
	defer os.Remove(tempFile.Name())
	defer tempFile.Close()

	// Base Seatbelt profile
	profileLines := []string{
		"(version 1)",
		"(deny default)",
		"(allow process-exec)",
		"(allow process-fork)",
		"(allow sysctl-read)",
		"(allow mach-lookup)",
		"(allow file-read*)", // Allow system reads for stability
		"(allow file-write*",
		"    (subpath \"/dev\")",
		"    (subpath \"/private/var\")",
		"    (subpath \"/var\")",
		"    (subpath \"/tmp\")",
		fmt.Sprintf("    (subpath \"%s\")", filepath.Join(homeDir, "AI_Projects")), // Allow writes inside AI_Projects root
		")",
	}

	// Network rules: macOS sandbox-exec does not support granular IP/host filtering.
	if len(s.allowedDomains) == 0 {
		// Network is closed completely, except for localhost and DNS
		profileLines = append(profileLines,
			"(deny network-outbound)",
			"(allow network-outbound (remote ip \"localhost:*\"))",
			"(allow network-outbound (remote ip \"*:53\"))", // DNS
		)
	} else {
		// Network is open because LLM authorized access to specific domains
		fmt.Printf("[macOS Sandbox] WARNING: LLM authorized access to domains %v.\n", s.allowedDomains)
		fmt.Println("[macOS Sandbox] Due to macOS sandbox-exec limitations, outbound network is opened for this process.")
		profileLines = append(profileLines, "(allow network-outbound)")
	}

	// Write dynamic write rules authorized by LLM
	for _, p := range s.allowedWrites {
		profileLines = append(profileLines, fmt.Sprintf("(allow file-write* (subpath \"%s\"))", p))
	}

	// Lock down the entire user home directory except permitted paths
	denyRules := []string{
		"(deny file-read* file-write*",
		"    (require-all",
		fmt.Sprintf("        (subpath \"%s\")", homeDir),
		fmt.Sprintf("        (require-not (subpath \"%s\"))", wd),
		fmt.Sprintf("        (require-not (subpath \"%s\"))", filepath.Join(homeDir, "AI_Projects")),
	}

	// Dynamically add exceptions for LLM-authorized paths
	for _, p := range s.allowedReads {
		if strings.HasPrefix(p, homeDir) && p != homeDir {
			if info, err := os.Stat(p); err == nil && info.IsDir() {
				denyRules = append(denyRules, fmt.Sprintf("        (require-not (subpath \"%s\"))", p))
			} else {
				denyRules = append(denyRules, fmt.Sprintf("        (require-not (literal \"%s\"))", p))
			}
		}
	}
	for _, p := range s.allowedWrites {
		if strings.HasPrefix(p, homeDir) && p != homeDir {
			if info, err := os.Stat(p); err == nil && info.IsDir() {
				denyRules = append(denyRules, fmt.Sprintf("        (require-not (subpath \"%s\"))", p))
			} else {
				denyRules = append(denyRules, fmt.Sprintf("        (require-not (literal \"%s\"))", p))
			}
		}
	}

	// Always enforce absolute block on SSH and Library directories
	denyRules = append(denyRules,
		"    )",
		")",
		"(deny file-read* file-write*",
		fmt.Sprintf("    (subpath \"%s\")", filepath.Join(homeDir, ".ssh")),
		fmt.Sprintf("    (subpath \"%s\")", filepath.Join(homeDir, "Library")),
		")",
	)
	profileLines = append(profileLines, denyRules...)

	// Write all rules to temporary profile file
	profileContent := strings.Join(profileLines, "\n")
	if _, err := tempFile.WriteString(profileContent); err != nil {
		return fmt.Errorf("write profile content failed: %w", err)
	}

	// Execute command via sandbox-exec
	args := append([]string{"-f", tempFile.Name()}, command...)
	cmd := exec.Command("sandbox-exec", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	err = cmd.Run()
	if err != nil {
		// Check if process was terminated due to a security violation (SIGABRT / exit code 134)
		if exitError, ok := err.(*exec.ExitError); ok {
			status := exitError.ExitCode()
			if status == 134 || status == -6 {
				return fmt.Errorf("process aborted by macOS kernel (security violation)")
			}
			return fmt.Errorf("command exited with code %d: %w", status, err)
		}
		return fmt.Errorf("command execution failed: %w", err)
	}

	return nil
}
