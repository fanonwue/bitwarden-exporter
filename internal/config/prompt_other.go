//go:build !linux

package config

import (
	"errors"
	"io"
	"os"
)

// isTerminal returns false on non-Linux targets (interactive no-echo prompting
// is implemented for Linux terminals).
func isTerminal(_ *os.File) bool {
	return false
}

func readTerminalPassword(_ *os.File, _ io.Writer, _ string) (string, error) {
	return "", errors.New("interactive password prompt is only supported on Linux")
}
