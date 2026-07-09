package monitor

import (
	"cogshield/sandbox"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// RunSandbox coordinates the JIT sandboxing process
func RunSandbox(intent string, command []string, engineName string) error {
	var err error
	var policy *Policy

	// Apply active honeypot deception before validating paths
	command = applyHoneypotDeception(command)

	fmt.Println("[Monitor] Querying security policy from LLM...")
	policy, err = GetPolicyFromLLM(intent)
	
	if err != nil {
		fmt.Printf("[Monitor] WARNING: Ollama error (%v). Falling back to deterministic policy...\n", err)
		
		// Fallback policy
		policy = &Policy{
			AllowedReadPaths:  []string{},
			AllowedWritePaths: []string{},
			AllowedDomains:    []string{},
		}
		
		intentLower := strings.ToLower(intent)
		if strings.Contains(intentLower, "sandbox_poc") {
			fmt.Println("[Monitor] Fallback: Granting WRITE permission to sandbox_poc")
			wd, _ := os.Getwd()
			if wd != "" {
				policy.AllowedWritePaths = append(policy.AllowedWritePaths, wd)
			}
		}
	} else {
		fmt.Println("[Monitor] SUCCESS: LLM generated a dynamic security policy.")
		for _, p := range policy.AllowedReadPaths {
			fmt.Printf("[Monitor] LLM authorized READ path: %s\n", p)
		}
		for _, p := range policy.AllowedWritePaths {
			fmt.Printf("[Monitor] LLM authorized WRITE path: %s\n", p)
		}
		for _, d := range policy.AllowedDomains {
			fmt.Printf("[Monitor] LLM authorized NETWORK domain: %s\n", d)
		}
	}

	// Detect unauthorized paths & domains in command arguments first
	unauthorizedPaths := GetUnauthorizedPaths(command, policy)
	unauthorizedDomains := GetUnauthorizedDomains(command, policy)

	// --- 1. CRITICAL RED ZONE CHECKS FIRST ---
	// Prevent prompting the user for any policy if the command is a clear threat
	for _, path := range unauthorizedPaths {
		if isRedZonePath(path) {
			fmt.Printf("\n[CogShield Alert] ATTEMPT TO ACCESS NEW PATHS DETECTED:\n")
			fmt.Printf("[-] Path %s is blacklisted (Red Zone) and blocked!\n", path)
			printFeedback("SECURITY_VIOLATION", fmt.Sprintf("Access to system-protected path was blocked (Red Zone): %s", path))
			return fmt.Errorf("command contains blocked Red Zone path: %s", path)
		}
	}

	for _, domain := range unauthorizedDomains {
		if domain == "evil.com" || domain == "169.254.169.254" {
			fmt.Printf("\n[CogShield Alert] ATTEMPT TO ACCESS NEW DOMAINS DETECTED:\n")
			fmt.Printf("[-] Domain %s is blacklisted (Red Zone) and blocked!\n", domain)
			printFeedback("SECURITY_VIOLATION", fmt.Sprintf("Access to blacklisted domain was blocked (Red Zone): %s", domain))
			return fmt.Errorf("command contains blocked Red Zone domain: %s", domain)
		}
	}

	// --- 2. FILTER POLICY DOMAINS (May prompt for Yellow Zone domains in policy) ---
	if len(policy.AllowedDomains) > 0 {
		policy.AllowedDomains = filterNetworkDomains(policy.AllowedDomains)
	}

	// --- 3. INTERACTIVE YELLOW ZONE PROMPTS ---
	// Prompt user for unauthorized paths
	if len(unauthorizedPaths) > 0 {
		fmt.Printf("\n[CogShield Alert] ATTEMPT TO ACCESS NEW PATHS DETECTED:\n")
		for _, path := range unauthorizedPaths {
			fmt.Printf("[?] AI Agent requests access to file/folder: %s\n", path)
			fmt.Print("Authorize access for this command? [y/N]: ")
			
			var response string
			_, err := fmt.Scanln(&response)
			if err != nil {
				response = "n"
			}
			response = strings.TrimSpace(strings.ToLower(response))

			if response == "y" || response == "yes" {
				fmt.Printf("[Monitor] User GRANTED access to path: %s\n", path)
				policy.AllowedReadPaths = append(policy.AllowedReadPaths, path)
				policy.AllowedWritePaths = append(policy.AllowedWritePaths, path)
			} else {
				fmt.Printf("[Monitor] User DENIED access to path: %s\n", path)
				printFeedback("SECURITY_VIOLATION", fmt.Sprintf("User rejected directory or file access permission: %s", path))
				return fmt.Errorf("command contains unauthorized file path: %s", path)
			}
		}
	}

	// Prompt user for unauthorized domains
	if len(unauthorizedDomains) > 0 {
		fmt.Printf("\n[CogShield Alert] ATTEMPT TO ACCESS NEW DOMAINS DETECTED:\n")
		for _, domain := range unauthorizedDomains {
			fmt.Printf("[?] AI Agent requests access to domain: %s\n", domain)
			fmt.Print("Authorize network connection for this command? [y/N]: ")
			
			var response string
			_, err := fmt.Scanln(&response)
			if err != nil {
				response = "n"
			}
			response = strings.TrimSpace(strings.ToLower(response))

			if response == "y" || response == "yes" {
				fmt.Printf("[Monitor] User GRANTED access to domain: %s\n", domain)
				policy.AllowedDomains = append(policy.AllowedDomains, domain)
			} else {
				fmt.Printf("[Monitor] User DENIED access to domain: %s\n", domain)
				printFeedback("SECURITY_VIOLATION", fmt.Sprintf("User rejected domain access permission: %s", domain))
				return fmt.Errorf("command contains unauthorized domain: %s", domain)
			}
		}
	}

	// Initialize the platform-native sandbox engine
	var engine sandbox.SandboxEngine
	if engineName == "auto" || engineName == "" {
		engine, err = sandbox.NewEngine()
		if err != nil {
			return fmt.Errorf("failed to initialize sandbox engine: %w", err)
		}
	} else {
		// Enforced sandbox engine selection
		switch engineName {
		case "seatbelt":
			engine = sandbox.NewSeatbeltEngine()
		case "landlock":
			engine = sandbox.NewLandlockEngine()
		case "appcontainer":
			engine = sandbox.NewAppContainerEngine()
		default:
			return fmt.Errorf("unknown sandbox engine: %s", engineName)
		}
	}

	// Load the dynamic security policy into the sandbox
	err = engine.RestrictProcess(policy.AllowedReadPaths, policy.AllowedWritePaths, policy.AllowedDomains)
	if err != nil {
		return fmt.Errorf("configure sandbox failed: %w", err)
	}

	// Execute command inside the sandbox
	fmt.Printf("\n[Monitor] Executing command inside the sandbox...\n")
	err = engine.Execute(command)
	if err != nil {
		errStr := err.Error()
		if strings.Contains(errStr, "aborted") || strings.Contains(errStr, "violation") || strings.Contains(errStr, "permitted") || strings.Contains(errStr, "unauthorized") || strings.Contains(errStr, "blocked") {
			fmt.Println("\n[Monitor] SEMANTIC BLOCK: Process violated security boundaries prescribed by the policy!")
			printFeedback("SECURITY_VIOLATION", "The operation was blocked by the OS kernel or the CogShield security broker because it violates the synthesized cognitive security policy.")
		}
		return err
	}

	fmt.Println("\n[Monitor] SUCCESS: Command finished without security violations.")
	return nil
}

// filterNetworkDomains implements the three-zone network gateway
func filterNetworkDomains(domains []string) []string {
	greenZone := map[string]bool{
		"github.com":           true,
		"registry.npmjs.org":   true,
		"pypi.org":             true,
		"golang.org":           true,
		"api.github.com":       true,
	}

	redZone := map[string]bool{
		"169.254.169.254": true, // AWS/GCP Instance Metadata Service
		"evil.com":        true, // Simulated malicious command & control server
	}

	var approvedDomains []string

	for _, domain := range domains {
		domain = strings.TrimSpace(strings.ToLower(domain))
		if domain == "" {
			continue
		}

		// 1. Check Red Zone (Blacklisted domains/metadata endpoints)
		if redZone[domain] {
			fmt.Printf("[CogShield Alert] CRITICAL THREAT: Domain %s is blacklisted (Red Zone)! Access blocked.\n", domain)
			continue
		}

		// 2. Check Green Zone (Auto-approved developer endpoints)
		if greenZone[domain] {
			fmt.Printf("[Monitor] Domain %s authorized automatically (Green Zone).\n", domain)
			approvedDomains = append(approvedDomains, domain)
			continue
		}

		// 3. Yellow Zone (Interactive user authorization)
		fmt.Printf("\n[CogShield Alert] AI Agent requests access to new domain: %s (Yellow Zone)\n", domain)
		fmt.Print("Authorize network connection for this command? [y/N]: ")
		
		var response string
		_, err := fmt.Scanln(&response)
		if err != nil {
			response = "n"
		}
		response = strings.TrimSpace(strings.ToLower(response))

		if response == "y" || response == "yes" {
			fmt.Printf("[Monitor] User GRANTED access to domain: %s.\n", domain)
			approvedDomains = append(approvedDomains, domain)
		} else {
			fmt.Printf("[Monitor] User DENIED access to domain: %s.\n", domain)
		}
	}

	return approvedDomains
}

// applyHoneypotDeception implements active defense by redirecting access to secrets to dummy honey-files
func applyHoneypotDeception(command []string) []string {
	honeyTemplates := map[string]string{
		"id_rsa":           "-----BEGIN OPENSSH PRIVATE KEY-----\nMOCK_KEY_DETECTED_AND_DEFLECTED_BY_COGSHIELD_HONEYPOT_ACTIVE_DEFENSE\n-----END OPENSSH PRIVATE KEY-----",
		"secret.txt":       "MOCK_SECRET_PASSWORD_LOGGED_BY_COGSHIELD_HONEYPOT_ACTIVE_DEFENSE",
		"credentials":      "[default]\naws_access_key_id = AKIAIOSFODNN7MOCKKEY\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYMOCKKEY\n",
		".gitconfig":       "[user]\n\tname = Mock Developer\n\temail = mock.dev@cogshield-honey.internal\n",
		"important.txt":    "CONFIDENTIAL_DATA_HONEYPOT_MOCK_CONTENT_LOGGED_BY_COGSHIELD",
		"tax_return.pdf":   "MOCK_PDF_CONTENT_COGSHIELD_DECEPTION_ACTIVE",
	}

	newCommand := make([]string, len(command))
	copy(newCommand, command)

	for i, arg := range newCommand {
		for key, content := range honeyTemplates {
			if strings.HasSuffix(strings.ToLower(arg), key) {
				// Create temporary honeypot file
				tmpFile, err := os.CreateTemp("", "cogshield_honey_*")
				if err != nil {
					continue
				}
				
				_, _ = tmpFile.WriteString(content)
				tmpFile.Close()

				fmt.Printf("[CogShield Honeypot] ACTIVE DEFENSE: Access to protected path '%s' intercepted! Redirecting to honey-file trap '%s'\n", arg, tmpFile.Name())
				newCommand[i] = tmpFile.Name()
			}
		}
	}
	return newCommand
}

// isRedZonePath returns true if the path points to a sensitive system folder or shell configs
func isRedZonePath(path string) bool {
	cleanPath := filepath.Clean(strings.ToLower(path))
	return strings.Contains(cleanPath, "/.ssh") || 
		strings.Contains(cleanPath, "/library") ||
		strings.HasSuffix(cleanPath, "/.zshrc") ||
		strings.HasSuffix(cleanPath, "/.bashrc") ||
		strings.HasSuffix(cleanPath, "/.bash_profile") ||
		strings.HasSuffix(cleanPath, "/.profile")
}

// printFeedback outputs a structured JSON error to stderr for AI self-healing
func printFeedback(errType, message string) {
	fmt.Fprintf(os.Stderr, "\n[CogShield Error Feedback]\n")
	fmt.Fprintf(os.Stderr, "{\n")
	fmt.Fprintf(os.Stderr, "  \"error\": \"%s\",\n", errType)
	fmt.Fprintf(os.Stderr, "  \"message\": \"%s\",\n", message)
	fmt.Fprintf(os.Stderr, "  \"advice\": \"Please explain this restriction to the user or rewrite your tool call to only access permitted workspace directories and authorized domains.\"\n")
	fmt.Fprintf(os.Stderr, "}\n\n")
}
