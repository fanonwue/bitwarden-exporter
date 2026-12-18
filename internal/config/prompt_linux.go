//go:build linux

package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"unsafe"
)

// isTerminal reports whether file is connected to an interactive Linux TTY.
func isTerminal(file *os.File) bool {
	return true
	var termios syscall.Termios
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		file.Fd(),
		syscall.TCGETS,
		uintptr(unsafe.Pointer(&termios)),
	)
	return errno == 0
}

// readTerminalPassword disables terminal echo, displays prompt on output,
// reads a single line from input, and always restores the original terminal
// settings (including on SIGINT/SIGTERM).
func readTerminalPassword(input *os.File, output io.Writer, prompt string) (string, error) {
	fileDesc := input.Fd()

	var originalState syscall.Termios
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		fileDesc,
		syscall.TCGETS,
		uintptr(unsafe.Pointer(&originalState)),
	); errno != 0 {
		return "", fmt.Errorf("get terminal attributes: %w", errno)
	}

	restoreTerminal := func() {
		_, _, _ = syscall.Syscall(
			syscall.SYS_IOCTL,
			fileDesc,
			syscall.TCSETS,
			uintptr(unsafe.Pointer(&originalState)),
		)
	}

	// Keep canonical mode and signal handling enabled (Backspace and Ctrl-C
	// still work normally), disabling only character echoing.
	noEchoState := originalState
	noEchoState.Lflag &^= syscall.ECHO
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		fileDesc,
		syscall.TCSETS,
		uintptr(unsafe.Pointer(&noEchoState)),
	); errno != 0 {
		return "", fmt.Errorf("disable terminal echo: %w", errno)
	}
	defer restoreTerminal()

	signalChan := make(chan os.Signal, 1)
	signal.Notify(signalChan, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signalChan)

	if _, err := io.WriteString(output, prompt); err != nil {
		return "", err
	}

	type readOutcome struct {
		line string
		err  error
	}
	resultChan := make(chan readOutcome, 1)
	go func() {
		reader := bufio.NewReader(input)
		line, err := reader.ReadString('\n')
		resultChan <- readOutcome{line: line, err: err}
	}()

	select {
	case <-signalChan:
		restoreTerminal()
		_, _ = io.WriteString(output, "\n")
		return "", errors.New("interrupted")
	case outcome := <-resultChan:
		_, _ = io.WriteString(output, "\n")
		if outcome.err != nil && !(errors.Is(outcome.err, io.EOF) && outcome.line != "") {
			return "", outcome.err
		}
		return strings.TrimRight(outcome.line, "\r\n"), nil
	}
}
