package main

import (
	"net/http"
	"os"
	"strings"
	"time"
)

type Resp struct {
	statusCode int
	word       string
}

func openFile(path string, dirTask *Task) ([]string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		dirTask.Logf("[!] Wordlist file '%s' doesn't exist: %v\n", path, err)
		return nil, err
	}
	words := strings.Fields(string(content))
	return words, nil
}

func busting(path string, targetURLs []string, dirTask *Task) []Resp {
	var responses []Resp
	dirTask.SetStatus("RUNNING")

	words, err := openFile(path, dirTask)
	if err != nil {
		dirTask.SetStatus("ERROR")
		return responses
	}

	client := &http.Client{
		Timeout: 5 * time.Second,
	}

	for _, baseURL := range targetURLs {
		dirTask.Logf("[*] Busting %s with %d words from %s...\n\n", baseURL, len(words), path)

		for _, word := range words {
			fullURL := strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(word, "/")
			resp, err := client.Get(fullURL)
			if err != nil {
				continue
			}
			resp.Body.Close()

			if resp.StatusCode != http.StatusNotFound {
				response := Resp{
					word:       word,
					statusCode: resp.StatusCode,
				}
				responses = append(responses, response)
				dirTask.Logf("[%d] /%s\n", resp.StatusCode, word)
			}
		}
		dirTask.Logf("\n")
	}

	dirTask.Logf("[+] Directory busting complete. Found %d endpoints.\n", len(responses))
	dirTask.SetStatus("DONE")
	return responses
}
