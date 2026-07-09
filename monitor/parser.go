package monitor

import (
	"os"
	"path/filepath"
	"strings"
)

// GetUnauthorizedPaths checks the command arguments and returns a list of paths
// that are not allowed by the generated AI security policy.
func GetUnauthorizedPaths(command []string, policy *Policy) []string {
	var unauthorized []string

	for _, arg := range command {
		arg = os.ExpandEnv(arg)
		// Check if the argument is a potential file or directory path
		if !strings.Contains(arg, "/") && !strings.Contains(arg, "\\") {
			continue
		}

		// Convert to absolute path for reliable comparison
		absPath, err := filepath.Abs(arg)
		if err != nil {
			continue
		}

		homeDir, _ := os.UserHomeDir()
		isUserPath := homeDir != "" && strings.HasPrefix(absPath, homeDir)
		
		if !isUserPath {
			// For system or external paths, verify existence to filter out compiler flags
			if _, err := os.Stat(absPath); os.IsNotExist(err) {
				continue
			}
		}

		// Exclude system directories (running binaries from /usr/bin, /bin, etc., is always allowed)
		if strings.HasPrefix(absPath, "/bin") || strings.HasPrefix(absPath, "/sbin") ||
			strings.HasPrefix(absPath, "/usr") || strings.HasPrefix(absPath, "/System") {
			continue
		}

		// Check if the path is allowed by the policy
		allowed := false
		
		// 1. Check against allowed write paths
		for _, w := range policy.AllowedWritePaths {
			absW, err := filepath.Abs(w)
			if err == nil && strings.HasPrefix(absPath, absW) {
				allowed = true
				break
			}
		}

		// 2. Check against allowed read paths (if write wasn't matched)
		if !allowed {
			for _, r := range policy.AllowedReadPaths {
				absR, err := filepath.Abs(r)
				if err == nil && strings.HasPrefix(absPath, absR) {
					allowed = true
					break
				}
			}
		}

		wd, _ := os.Getwd()
		// 3. Base project workspace and system temp paths (allowed by default)
		if !allowed && ((wd != "" && strings.HasPrefix(absPath, wd)) ||
			strings.HasPrefix(absPath, os.TempDir()) ||
			strings.HasPrefix(absPath, "/private/var") ||
			strings.HasPrefix(absPath, "/tmp")) {
			allowed = true
		}

		if !allowed {
			unauthorized = append(unauthorized, absPath)
		}
	}
	return unauthorized
}

// GetUnauthorizedDomains checks the command arguments and returns a list of domains
// that are accessed by the command but not allowed by the generated policy.
func GetUnauthorizedDomains(command []string, policy *Policy) []string {
	var unauthorized []string

	for _, arg := range command {
		arg = os.ExpandEnv(arg)
		domain := extractDomain(arg)
		if domain == "" {
			continue
		}

		// Exclude standard loopback
		if domain == "localhost" || domain == "127.0.0.1" {
			continue
		}

		// Check if domain is allowed
		allowed := false
		for _, d := range policy.AllowedDomains {
			if strings.ToLower(domain) == strings.ToLower(d) {
				allowed = true
				break
			}
		}

		if !allowed {
			unauthorized = append(unauthorized, domain)
		}
	}
	return unauthorized
}

func extractDomain(arg string) string {
	argLower := strings.ToLower(arg)
	
	// Remove protocol prefix if present
	if strings.HasPrefix(argLower, "http://") {
		arg = arg[7:]
	} else if strings.HasPrefix(argLower, "https://") {
		arg = arg[8:]
	}

	// Split path parts
	parts := strings.Split(arg, "/")
	hostPort := parts[0]

	// Split port if present
	hostParts := strings.Split(hostPort, ":")
	host := hostParts[0]

	// Verify if it looks like a domain or IP (contains a dot, no path separators)
	if strings.Contains(host, ".") && !strings.Contains(host, "/") && !strings.Contains(host, "\\") {
		return host
	}
	return ""
}
