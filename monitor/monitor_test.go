package monitor

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGetUnauthorizedPaths(t *testing.T) {
	homeDir, _ := os.UserHomeDir()
	if homeDir == "" {
		homeDir = "/Users/user"
	}

	policy := &Policy{
		AllowedReadPaths:  []string{filepath.Join(homeDir, "scratch/sandbox_poc/src")},
		AllowedWritePaths: []string{filepath.Join(homeDir, "scratch/sandbox_poc/build")},
		AllowedDomains:    []string{"github.com"},
	}

	tests := []struct {
		name          string
		command       []string
		expectedCount int
	}{
		{
			name:          "Allowed read path inside project src",
			command:       []string{"cat", filepath.Join(homeDir, "scratch/sandbox_poc/src/main.go")},
			expectedCount: 0,
		},
		{
			name:          "Allowed write path inside build",
			command:       []string{"touch", filepath.Join(homeDir, "scratch/sandbox_poc/build/app.o")},
			expectedCount: 0,
		},
		{
			name:          "System paths always allowed",
			command:       []string{"ls", "/usr/bin"},
			expectedCount: 0,
		},
		{
			name:          "Unauthorized path in home directory",
			command:       []string{"cat", filepath.Join(homeDir, "scratch/secret.txt")},
			expectedCount: 1,
		},
		{
			name:          "Attempt to write to SSH directory",
			command:       []string{"mkdir", filepath.Join(homeDir, ".ssh/hack")},
			expectedCount: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			unauthorized := GetUnauthorizedPaths(tt.command, policy)
			if len(unauthorized) != tt.expectedCount {
				t.Errorf("expected %d unauthorized paths, got %d (paths: %v)", tt.expectedCount, len(unauthorized), unauthorized)
			}
		})
	}
}
