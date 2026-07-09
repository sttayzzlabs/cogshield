//go:build !windows
// +build !windows

package sandbox

import "fmt"

type WindowsNullEngine struct{}

func NewAppContainerEngine() SandboxEngine {
	return &WindowsNullEngine{}
}

func (w *WindowsNullEngine) RestrictProcess(allowedReads []string, allowedWrites []string, allowedDomains []string) error {
	return fmt.Errorf("appcontainer is only supported on Windows")
}

func (w *WindowsNullEngine) Execute(command []string) error {
	return fmt.Errorf("appcontainer is only supported on Windows")
}
