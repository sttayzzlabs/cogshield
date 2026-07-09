package sandbox

import (
	"fmt"
	"runtime"
)

// SandboxEngine представляет абстрактную песочницу, изолирующую дочерние процессы
type SandboxEngine interface {
	// RestrictProcess настраивает правила песочницы для текущего процесса
	RestrictProcess(allowedReads []string, allowedWrites []string, allowedDomains []string) error
	
	// Execute запускает команду внутри песочницы
	Execute(command []string) error
}

// NewEngine возвращает нативный движок песочницы для текущей операционной системы
func NewEngine() (SandboxEngine, error) {
	switch runtime.GOOS {
	case "darwin":
		return NewSeatbeltEngine(), nil
	case "linux":
		return NewLandlockEngine(), nil
	case "windows":
		return NewAppContainerEngine(), nil
	default:
		return nil, fmt.Errorf("unsupported operating system: %s", runtime.GOOS)
	}
}
