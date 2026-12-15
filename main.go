package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/term"
)

// Task represents a background process and its thread-safe output buffer
type Task struct {
	ID      string
	Name    string
	mu      sync.RWMutex
	output  bytes.Buffer
	status  string
	version atomic.Uint64
}

func NewTask(id, name string) *Task {
	t := &Task{
		ID:     id,
		Name:   name,
		status: "WAITING",
	}
	t.version.Store(1)
	return t
}

func (t *Task) bump() {
	t.version.Add(1)
}

// Write implements io.Writer so os/exec can stream directly into Task safely
func (t *Task) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.bump()
	return t.output.Write(p)
}

func (t *Task) Logf(format string, args ...any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.bump()
	fmt.Fprintf(&t.output, format, args...)
}

func (t *Task) SetStatus(status string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.status != status {
		t.status = status
		t.bump()
	}
}

func (t *Task) GetStatus() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.status
}

func (t *Task) GetOutput() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.output.String()
}

func (t *Task) Version() uint64 {
	return t.version.Load()
}

func clearScreen() {
	fmt.Print("\033[H\033[2J")
}

// tailLines slices output to fit the terminal viewport height so long scans don't scroll off screen
func tailLines(raw string, maxLines, maxCols int) (string, int, int) {
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	total := len(lines)

	if maxLines < 5 {
		maxLines = 5
	}
	start := 0
	if total > maxLines {
		start = total - maxLines
	}

	visible := lines[start:]
	if maxCols > 10 {
		for i, line := range visible {
			if len(line) > maxCols {
				visible[i] = line[:maxCols-3] + "..."
			}
		}
	}

	return strings.Join(visible, "\r\n"), total - start, total
}

func main() {
	domain := flag.String("d", "", "Domain of the website we are going to scan")
	path := flag.String("path", "common.txt", "Wordlist file path")
	flag.Parse()

	if *domain == "" {
		fmt.Println("Usage: go run . -d <domain> [-path common.txt]")
		os.Exit(1)
	}

	// Validate wordlist path immediately before launching scans or entering raw mode
	info, err := os.Stat(*path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Wordlist error (%s): %v\n", *path, err)
		os.Exit(1)
	}
	if info.IsDir() {
		fmt.Fprintf(os.Stderr, "Wordlist error: '%s' is a directory, not a file\n", *path)
		os.Exit(1)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup

	nmapTask := NewTask("1", "Nmap Port & Service Scan")
	dirTask := NewTask("2", "Directory Busting")

	tasks := map[string]*Task{
		"1": nmapTask,
		"2": dirTask,
	}

	// Launch port checker (which spawns directory busting once real -sV results identify HTTP/HTTPS)
	wg.Add(1)
	go func() {
		defer wg.Done()
		runPortChecker(ctx, &wg, *domain, *path, nmapTask, dirTask)
	}()

	fd := int(os.Stdin.Fd())
	oldState, err := term.MakeRaw(fd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to enter raw terminal mode: %v\n", err)
		os.Exit(1)
	}
	defer term.Restore(fd, oldState)

	activeView := "menu" // "menu", "1", or "2"
	var lastRenderedView string
	var lastV1, lastV2 uint64
	var lastWidth, lastHeight int

	keyChan := make(chan byte)

	// Background goroutine to capture single keystrokes; returns cleanly on error/EOF
	go func() {
		buf := make([]byte, 1)
		for {
			n, err := os.Stdin.Read(buf)
			if err != nil {
				return
			}
			if n > 0 {
				keyChan <- buf[0]
			}
		}
	}()

	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	render := func(force bool) {
		width, height, err := term.GetSize(fd)
		if err != nil || width <= 0 || height <= 0 {
			width, height = 100, 30
		}

		v1 := nmapTask.Version()
		v2 := dirTask.Version()

		// Avoid clearing and redrawing when nothing has changed
		if !force &&
			activeView == lastRenderedView &&
			v1 == lastV1 &&
			v2 == lastV2 &&
			width == lastWidth &&
			height == lastHeight {
			return
		}

		lastRenderedView = activeView
		lastV1 = v1
		lastV2 = v2
		lastWidth = width
		lastHeight = height

		clearScreen()
		if activeView == "menu" {
			fmt.Printf("=== ETH-SCRIPTS RECON MENU (Target: %s) ===\r\n\r\n", *domain)
			fmt.Printf("  [1] %-28s [%s]\r\n", nmapTask.Name, nmapTask.GetStatus())
			fmt.Printf("  [2] %-28s [%s]\r\n", dirTask.Name, dirTask.GetStatus())
			fmt.Print("\r\nPress [1] or [2] to view live output | Press [x] to exit\r\n")
		} else if task, ok := tasks[activeView]; ok {
			fmt.Printf("=== %s [%s] (Press 'q' for menu | 'x' to quit) ===\r\n\r\n", task.Name, task.GetStatus())
			// Reserve 5 lines for header & footer
			viewportLines := height - 5
			body, shown, total := tailLines(task.GetOutput(), viewportLines, width)
			fmt.Print(body)
			fmt.Printf("\r\n\r\n--- Showing last %d/%d lines | Press 'q' to return to menu ---\r\n", shown, total)
		}
	}

	render(true)

	for {
		select {
		case key := <-keyChan:
			switch key {
			case 'x', 3: // 'x' or Ctrl+C
				clearScreen()
				fmt.Print("Cancelling active scans and cleaning up...\r\n")
				cancel()

				// Wait briefly for child processes/goroutines to terminate cleanly
				done := make(chan struct{})
				go func() {
					wg.Wait()
					close(done)
				}()

				select {
				case <-done:
					fmt.Print("All background processes stopped.\r\n")
				case <-time.After(2 * time.Second):
					fmt.Print("Cleanup timed out; exiting.\r\n")
				}
				return
			case 'q':
				if activeView != "menu" {
					activeView = "menu"
					render(true)
				}
			case '1', '2':
				if activeView == "menu" {
					activeView = string(key)
					render(true)
				}
			}
		case <-ticker.C:
			render(false)
		}
	}
}
