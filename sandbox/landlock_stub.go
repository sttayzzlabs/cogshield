//go:build !linux
// +build !linux

package sandbox

import "fmt"

type NullEngine struct{}

func NewLandlockEngine() SandboxEngine {
	return &NullEngine{}
}

func (n *NullEngine) RestrictProcess(allowedReads []string, allowedWrites []string, allowedDomains []string) error {
	return fmt.Errorf("landlock LSM is only supported on Linux")
}

func (n *NullEngine) Execute(command []string) error {
	return fmt.Errorf("landlock LSM is only supported on Linux")
}
