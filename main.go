package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"
)

// Task represents a background process and its thread-safe output buffer
type Task struct {
	ID     string
	Name   string
	mu     sync.RWMutex
	output bytes.Buffer
	status string
}

func NewTask(id, name string) *Task {
	return &Task{
		ID:     id,
		Name:   name,
		status: "WAITING",
	}
}

// Write implements io.Writer so os/exec or fmt.Fprintf can stream into Task safely
func (t *Task) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.output.Write(p)
}

func (t *Task) Logf(format string, args ...any) {
	t.mu.Lock()
	defer t.mu.Unlock()
	fmt.Fprintf(&t.output, format, args...)
}

func (t *Task) SetStatus(status string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.status = status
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

func clearScreen() {
	fmt.Print("\033[H\033[2J")
}

func main() {
	domain := flag.String("d", "", "Domain of the website we are going to scan")
	path := flag.String("path", "common.txt", "Wordlist file path")
	flag.Parse()

	if *domain == "" {
		fmt.Println("Usage: go run . -d <domain> [-path common.txt]")
		os.Exit(1)
	}

	// Create tasks matching the user's two workflows
	nmapTask := NewTask("1", "Nmap Port & Service Scan")
	dirTask := NewTask("2", "Directory Busting")

	tasks := map[string]*Task{
		"1": nmapTask,
		"2": dirTask,
	}

	// Launch port checker (which automatically spawns directory busting when HTTP/HTTPS is found)
	go RunPortChecker(*domain, *path, nmapTask, dirTask)

	// Enable raw terminal mode so single keypresses ('1', '2', 'q', 'x') register immediately
	fd := int(os.Stdin.Fd())
	oldState, err := term.MakeRaw(fd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to enter raw terminal mode: %v\n", err)
		os.Exit(1)
	}
	defer term.Restore(fd, oldState)

	activeView := "menu" // "menu", "1", or "2"
	keyChan := make(chan byte)

	// Background goroutine to capture single keystrokes
	go func() {
		buf := make([]byte, 1)
		for {
			n, err := os.Stdin.Read(buf)
			if err == nil && n > 0 {
				keyChan <- buf[0]
			}
		}
	}()

	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()

	render := func() {
		clearScreen()
		if activeView == "menu" {
			fmt.Printf("=== ETH-SCRIPTS RECON MENU (Target: %s) ===\r\n\r\n", *domain)
			fmt.Printf("  [1] %-28s [%s]\r\n", nmapTask.Name, nmapTask.GetStatus())
			fmt.Printf("  [2] %-28s [%s]\r\n", dirTask.Name, dirTask.GetStatus())
			fmt.Print("\r\nPress [1] or [2] to view live output | Press [x] to exit\r\n")
		} else if task, ok := tasks[activeView]; ok {
			fmt.Printf("=== %s [%s] (Press 'q' to return to menu) ===\r\n\r\n", task.Name, task.GetStatus())
			// Convert \n to \r\n so raw mode renders newlines cleanly
			formatted := strings.ReplaceAll(task.GetOutput(), "\n", "\r\n")
			fmt.Print(formatted)
			fmt.Print("\r\n\r\n--- Press 'q' to return to menu ---\r\n")
		}
	}

	render()

	for {
		select {
		case key := <-keyChan:
			switch key {
			case 'x', 3: // 'x' or Ctrl+C
				clearScreen()
				fmt.Print("Exiting...\r\n")
				return
			case 'q':
				if activeView != "menu" {
					activeView = "menu"
					render()
				}
			case '1', '2':
				if activeView == "menu" {
					activeView = string(key)
					render()
				}
			}
		case <-ticker.C:
			render()
		}
	}
}
