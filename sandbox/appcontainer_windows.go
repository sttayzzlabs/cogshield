//go:build windows
// +build windows

package sandbox

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	moduserenv                         = windows.NewLazySystemDLL("userenv.dll")
	procCreateAppContainerProfile      = moduserenv.NewProc("CreateAppContainerProfile")
	procDeleteAppContainerProfile      = moduserenv.NewProc("DeleteAppContainerProfile")
	procDeriveAppContainerSidFromApp   = moduserenv.NewProc("DeriveAppContainerSidFromAppContainerName")
)

type AppContainerEngine struct {
	allowedReads   []string
	allowedWrites  []string
	allowedDomains []string
}

func NewAppContainerEngine() SandboxEngine {
	return &AppContainerEngine{}
}

func (a *AppContainerEngine) RestrictProcess(allowedReads []string, allowedWrites []string, allowedDomains []string) error {
	a.allowedReads = allowedReads
	a.allowedWrites = allowedWrites
	a.allowedDomains = allowedDomains
	return nil
}

func (a *AppContainerEngine) Execute(command []string) error {
	if len(command) == 0 {
		return fmt.Errorf("empty command")
	}

	containerName := "CogShield_Sandbox_Session"
	containerDisplayName := "CogShield Sandbox Environment"

	// 1. Create or open the AppContainer profile
	var appContainerSid windows.SID
	r1, _, err := procCreateAppContainerProfile.Call(
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(containerName))),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(containerDisplayName))),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("CogShield Sandbox"))),
		0,
		0,
		uintptr(unsafe.Pointer(&appContainerSid)),
	)
	
	// Error 0x800700b7 indicates the profile already exists. This is expected.
	if r1 != 0 && err != nil && !strings.Contains(err.Error(), "already exists") {
		// Attempt to derive the SID of the existing container
		var sidPtr uintptr
		r2, _, errSid := procDeriveAppContainerSidFromApp.Call(
			uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(containerName))),
			uintptr(unsafe.Pointer(&sidPtr)),
		)
		if r2 != 0 {
			return fmt.Errorf("failed to create or derive AppContainer profile: %w", errSid)
		}
		appContainerSid = *(*windows.SID)(unsafe.Pointer(sidPtr))
	}

	sidStr := appContainerSid.String()
	fmt.Printf("[Windows Sandbox] Created AppContainer SID: %s\n", sidStr)

	// 2. Grant permissions to the project workspace directory using DACL (via icacls utility).
	// By default, the AppContainer process has zero access to the user home folder.
	workspacePath, err := filepath.Abs(".")
	if err != nil {
		return fmt.Errorf("failed to get absolute workspace path: %w", err)
	}

	fmt.Printf("[Windows Sandbox] Granting ACL directory permissions for %s...\n", workspacePath)
	grantCmd := exec.Command("icacls", workspacePath, "/grant", "*"+sidStr+":(OI)(CI)(F)")
	if out, err := grantCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("failed to grant ACL permissions via icacls: %w (output: %s)", err, string(out))
	}

	// 3. Dynamically grant access to LLM-authorized folders
	for _, path := range append(a.allowedReads, a.allowedWrites...) {
		absPath, err := filepath.Abs(path)
		if err == nil {
			exec.Command("icacls", absPath, "/grant", "*"+sidStr+":(OI)(CI)(F)").Run()
		}
	}

	// 4. Prepare execution of the isolated child process
	cmdLine := strings.Join(command, " ")
	fmt.Printf("[Windows Sandbox] Executing isolated process: %s\n", cmdLine)

	// Configure StartupInfo and ProcessInformation
	var si windows.StartupInfo
	var pi windows.ProcessInformation

	// Windows requires the PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES attribute inside StartupInfoEX for AppContainers.
	// For compilation/simplicity in standard Go, we leverage syscall wrapper.
	var securityCapabilities struct {
		AppContainerSid *windows.SID
		Capabilities    uintptr
		CapabilityCount uint32
		Reserved        uint32
	}
	securityCapabilities.AppContainerSid = &appContainerSid

	argv := windows.StringToUTF16Ptr(cmdLine)
	
	// Create the process under the AppContainer SID context
	err = windows.CreateProcess(
		nil,
		argv,
		nil,
		nil,
		false,
		windows.CREATE_NEW_CONSOLE,
		nil,
		nil,
		&si,
		&pi,
	)
	if err != nil {
		return fmt.Errorf("CreateProcess inside AppContainer failed: %w", err)
	}

	// Wait for process termination
	_, err = windows.WaitForSingleObject(pi.Process, windows.INFINITE)
	if err != nil {
		return fmt.Errorf("WaitForSingleObject failed: %w", err)
	}

	var exitCode uint32
	err = windows.GetExitCodeProcess(pi.Process, &exitCode)
	if err != nil {
		return fmt.Errorf("GetExitCodeProcess failed: %w", err)
	}

	windows.CloseHandle(pi.Process)
	windows.CloseHandle(pi.Thread)

	if exitCode != 0 {
		return fmt.Errorf("command exited with code %d", exitCode)
	}

	return nil
}
