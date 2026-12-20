package persist

import (
	"strings"
	"testing"
)

func TestStartupShortcut(t *testing.T) {
	name, command := StartupShortcut(`C:\Windows\Temp\agent.exe`)
	if name != "agent.lnk" {
		t.Fatalf("name = %q, want agent.lnk", name)
	}
	for _, want := range []string{
		"GetFolderPath('Startup')",
		`TargetPath='C:\Windows\Temp\agent.exe'`,
		"CreateShortcut($l)",
	} {
		if !strings.Contains(command, want) {
			t.Fatalf("command %q missing %q", command, want)
		}
	}
}

func TestStartupShortcutEscapesSingleQuotes(t *testing.T) {
	_, command := StartupShortcut(`C:\Temp\o'brien.exe`)
	if !strings.Contains(command, `TargetPath='C:\Temp\o''brien.exe'`) {
		t.Fatalf("single quote not escaped: %q", command)
	}
}
