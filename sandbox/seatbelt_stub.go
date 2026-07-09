//go:build !darwin
// +build !darwin

package sandbox

import "fmt"

type SeatbeltNullEngine struct{}

func NewSeatbeltEngine() SandboxEngine {
	return &SeatbeltNullEngine{}
}

func (s *SeatbeltNullEngine) RestrictProcess(allowedReads []string, allowedWrites []string, allowedDomains []string) error {
	return fmt.Errorf("macOS Seatbelt sandbox is only supported on Darwin")
}

func (s *SeatbeltNullEngine) Execute(command []string) error {
	return fmt.Errorf("macOS Seatbelt sandbox is only supported on Darwin")
}
