package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"golang.org/x/term"
)

// ErrPromptInterrupted is returned when interactive password input is aborted
// by an interrupt or termination signal.
var ErrPromptInterrupted = errors.New("interrupted")

// isTerminal reports whether file is connected to an interactive terminal.
func isTerminal(file *os.File) bool {
	return term.IsTerminal(int(file.Fd()))
}

// readTerminalPassword disables terminal echo, displays prompt on output,
// reads a single line from input, and restores the original terminal settings
// (including on interrupt/termination signals).
func readTerminalPassword(input *os.File, output io.Writer, prompt string) (string, error) {
	fileDesc := int(input.Fd())

	originalState, err := term.GetState(fileDesc)
	if err != nil {
		return "", fmt.Errorf("get terminal attributes: %w", err)
	}
	restoreTerminal := func() {
		_ = term.Restore(fileDesc, originalState)
	}
	defer restoreTerminal()

	signalChan := make(chan os.Signal, 1)
	signal.Notify(signalChan, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signalChan)

	if _, err := io.WriteString(output, prompt); err != nil {
		return "", err
	}

	type readOutcome struct {
		password []byte
		err      error
	}
	resultChan := make(chan readOutcome, 1)
	go func() {
		password, readErr := term.ReadPassword(fileDesc)
		resultChan <- readOutcome{password: password, err: readErr}
	}()

	select {
	case <-signalChan:
		restoreTerminal()
		_, _ = io.WriteString(output, "\n")
		return "", ErrPromptInterrupted
	case outcome := <-resultChan:
		_, _ = io.WriteString(output, "\n")
		if outcome.err != nil && !(errors.Is(outcome.err, io.EOF) && len(outcome.password) > 0) {
			return "", outcome.err
		}
		return strings.TrimRight(string(outcome.password), "\r\n"), nil
	}
}
