package main

import (
	"context"
	"encoding/xml"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
)

type Run struct {
	Ports []struct {
		ID    string `xml:"portid,attr"`
		State struct {
			State string `xml:"state,attr"`
		} `xml:"state"`
		Service struct {
			Name   string `xml:"name,attr"`
			Tunnel string `xml:"tunnel,attr"`
		} `xml:"service"`
	} `xml:"host>ports>port"`
}

func extractWebTargets(domain string, run Run) []string {
	var webTargets []string
	seen := make(map[string]bool)

	for _, p := range run.Ports {
		if p.State.State != "open" {
			continue
		}

		svc := strings.ToLower(p.Service.Name)
		tunnel := strings.ToLower(p.Service.Tunnel)

		// Rely purely on verified -sV service names (no port-number fallbacks)
		if !strings.HasPrefix(svc, "http") {
			continue
		}

		scheme := "http"
		if strings.HasPrefix(svc, "https") || tunnel == "ssl" {
			scheme = "https"
		}

		target := scheme + "://" + domain + ":" + p.ID
		if !seen[target] {
			seen[target] = true
			webTargets = append(webTargets, target)
		}
	}

	return webTargets
}

func runPortChecker(ctx context.Context, wg *sync.WaitGroup, domain, wordlistPath string, nmapTask, dirTask *Task) {
	nmapTask.SetStatus("RUNNING (Discovery)")
	nmapTask.Logf("[*] Resolving host: %s\n", domain)

	ips, err := net.LookupHost(domain)
	if err != nil {
		nmapTask.Logf("[!] DNS lookup failed: %v\n", err)
		nmapTask.SetStatus("ERROR")
		dirTask.SetStatus("ABORTED")
		return
	}

	targetIP := ips[0]
	nmapTask.Logf("[*] Target IP: %s\n", targetIP)

	// Phase 1: Fast full-port discovery with XML output
	cmd := exec.CommandContext(ctx, "nmap", "-sT", "-Pn", "-p-", "-T4", "--open", "-oX", "-", targetIP)
	nmapTask.Logf("[*] Phase 1: %s\n\n", cmd.String())

	openXML, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			nmapTask.Logf("\n[!] Scan cancelled.\n")
			nmapTask.SetStatus("CANCELLED")
			dirTask.SetStatus("CANCELLED")
			return
		}
		nmapTask.Logf("[!] Initial nmap scan failed: %v\n", err)
		nmapTask.SetStatus("ERROR")
		dirTask.SetStatus("ABORTED")
		return
	}

	var discoveryRun Run
	if err := xml.Unmarshal(openXML, &discoveryRun); err != nil {
		nmapTask.Logf("[!] Failed to parse phase 1 nmap XML: %v\n", err)
		nmapTask.SetStatus("ERROR")
		dirTask.SetStatus("ABORTED")
		return
	}

	var ports []string
	for _, p := range discoveryRun.Ports {
		if p.State.State == "open" {
			ports = append(ports, p.ID)
			nmapTask.Logf("[+] Open Port: %s (%s)\n", p.ID, p.Service.Name)
		}
	}

	if len(ports) == 0 {
		nmapTask.Logf("[-] No open ports found.\n")
		nmapTask.SetStatus("DONE")
		dirTask.Logf("[-] No open ports detected; skipping directory busting.\n")
		dirTask.SetStatus("SKIPPED")
		return
	}

	// Phase 2: Targeted deep service & script scan (-sV -sC), outputting normal text to stdout AND XML to a temp file
	tmpXML, err := os.CreateTemp("", "nmap-deep-*.xml")
	if err != nil {
		nmapTask.Logf("[!] Failed to create temp XML file: %v\n", err)
		nmapTask.SetStatus("ERROR")
		dirTask.SetStatus("ABORTED")
		return
	}
	tmpXMLPath := tmpXML.Name()
	tmpXML.Close()
	defer os.Remove(tmpXMLPath)

	portsString := strings.Join(ports, ",")
	nmapTask.Logf("\n[*] Open ports: %s\n", portsString)
	nmapTask.SetStatus("RUNNING (Deep Scan)")
	dirTask.SetStatus("WAITING (For -sV)")

	deepCmd := exec.CommandContext(ctx, "nmap", "-sT", "-Pn", "-sV", "-sC", "-p", portsString, "-oN", "-", "-oX", tmpXMLPath, targetIP)
	nmapTask.Logf("[*] Phase 2: %s\n\n", deepCmd.String())

	deepCmd.Stdout = nmapTask
	deepCmd.Stderr = nmapTask

	if err := deepCmd.Run(); err != nil {
		if ctx.Err() != nil {
			nmapTask.Logf("\n[!] Deep scan cancelled.\n")
			nmapTask.SetStatus("CANCELLED")
			dirTask.SetStatus("CANCELLED")
			return
		}
		nmapTask.Logf("\n[!] Deep scan failed: %v\n", err)
		nmapTask.SetStatus("ERROR")
		dirTask.SetStatus("ABORTED")
		return
	}

	nmapTask.Logf("\n[+] Full scan complete.\n")
	nmapTask.SetStatus("DONE")

	// Parse Phase 2 XML so web target detection uses real -sV service & tunnel="ssl" info
	deepXMLBytes, err := os.ReadFile(tmpXMLPath)
	if err != nil {
		dirTask.Logf("[!] Failed to read phase 2 XML: %v\n", err)
		dirTask.SetStatus("ERROR")
		return
	}

	var deepRun Run
	if err := xml.Unmarshal(deepXMLBytes, &deepRun); err != nil {
		dirTask.Logf("[!] Failed to parse phase 2 XML: %v\n", err)
		dirTask.SetStatus("ERROR")
		return
	}

	webTargets := extractWebTargets(domain, deepRun)
	if len(webTargets) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			busting(ctx, targetIP, wordlistPath, webTargets, dirTask)
		}()
	} else {
		dirTask.Logf("[-] No HTTP/HTTPS services confirmed by -sV; skipping directory busting.\n")
		dirTask.SetStatus("SKIPPED")
	}
}
