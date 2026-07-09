//go:build linux
// +build linux

package sandbox

import (
	"fmt"
	"os"
	"os/exec"

	"github.com/landlock-lsm/go-landlock/landlock"
)

type LandlockEngine struct {
	allowedReads   []string
	allowedWrites  []string
	allowedDomains []string
}

func NewLandlockEngine() SandboxEngine {
	return &LandlockEngine{}
}

func (l *LandlockEngine) RestrictProcess(allowedReads []string, allowedWrites []string, allowedDomains []string) error {
	l.allowedReads = allowedReads
	l.allowedWrites = allowedWrites
	l.allowedDomains = allowedDomains
	return nil
}

func (l *LandlockEngine) Execute(command []string) error {
	if len(command) == 0 {
		return fmt.Errorf("empty command")
	}

	// Prepare path arrays for Landlock rules
	var roPaths []landlock.PathOpt
	var rwPaths []landlock.PathOpt

	// System directories required to execute binaries (Read-Only)
	systemRO := []string{"/bin", "/sbin", "/usr", "/lib", "/lib64", "/etc", "/proc", "/sys"}
	for _, p := range systemRO {
		if _, err := os.Stat(p); err == nil {
			roPaths = append(roPaths, landlock.RODirs(p))
		}
	}

	// Add dynamically LLM-authorized read paths
	for _, p := range l.allowedReads {
		if info, err := os.Stat(p); err == nil {
			if info.IsDir() {
				roPaths = append(roPaths, landlock.RODirs(p))
			} else {
				roPaths = append(roPaths, landlock.ROFiles(p))
			}
		}
	}

	// Allow writes to temporary system directories
	systemRW := []string{"/tmp", "/var/tmp", "/dev"}
	for _, p := range systemRW {
		if _, err := os.Stat(p); err == nil {
			rwPaths = append(rwPaths, landlock.RWDirs(p))
		}
	}

	// Add dynamically LLM-authorized write paths
	for _, p := range l.allowedWrites {
		if info, err := os.Stat(p); err == nil {
			if info.IsDir() {
				rwPaths = append(rwPaths, landlock.RWDirs(p))
			} else {
				rwPaths = append(rwPaths, landlock.RWFiles(p))
			}
		}
	}

	// Combine rules. Landlock restricts everything else by default.
	// BestEffort() allows program execution on older Linux kernels lacking Landlock support.
	err := landlock.V1.BestEffort().RestrictPaths(
		append(roPaths, rwPaths...)...,
	)
	if err != nil {
		return fmt.Errorf("landlock restriction failed: %w", err)
	}

	// Launch command. The child process inherits the Landlock restrictions.
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	// Network isolation on Linux (netns):
	// To completely isolate the network on Linux, we can uncomment this configuration
	// which creates a new, isolated network namespace for the child process.
	// cmd.SysProcAttr = &syscall.SysProcAttr{
	//     Cloneflags: syscall.CLONE_NEWNET,
	// }

	err = cmd.Run()
	if err != nil {
		if exitError, ok := err.(*exec.ExitError); ok {
			return fmt.Errorf("command exited with code %d: %w", exitError.ExitCode(), err)
		}
		return fmt.Errorf("execution error: %w", err)
	}

	return nil
}
