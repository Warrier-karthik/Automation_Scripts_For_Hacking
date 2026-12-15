package main

import (
	"encoding/xml"
	"net"
	"os/exec"
	"strings"
)

type Run struct {
	Ports []struct {
		ID    string `xml:"portid,attr"`
		State struct {
			State string `xml:"state,attr"`
		} `xml:"state"`
		Service struct {
			Name string `xml:"name,attr"`
		} `xml:"service"`
	} `xml:"host>ports>port"`
}

func RunPortChecker(domain, wordlistPath string, nmapTask, dirTask *Task) {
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

	// Step 1: Fast full-port discovery with XML output
	cmd := exec.Command("nmap", "-sT", "-Pn", "-p-", "-T4", "--open", "-oX", "-", targetIP)
	nmapTask.Logf("[*] Running: %s\n\n", cmd.String())

	openXML, err := cmd.Output()
	if err != nil {
		nmapTask.Logf("[!] Initial nmap scan failed: %v\n", err)
		nmapTask.SetStatus("ERROR")
		dirTask.SetStatus("ABORTED")
		return
	}

	var run Run
	if err := xml.Unmarshal(openXML, &run); err != nil {
		nmapTask.Logf("[!] Failed to parse nmap XML: %v\n", err)
		nmapTask.SetStatus("ERROR")
		return
	}

	var ports []string
	var webTargets []string

	for _, p := range run.Ports {
		if p.State.State == "open" {
			ports = append(ports, p.ID)
			nmapTask.Logf("[+] Open Port: %s (%s)\n", p.ID, p.Service.Name)

			if p.Service.Name == "http" || p.ID == "80" || p.ID == "8080" {
				webTargets = append(webTargets, "http://"+domain+":"+p.ID)
			} else if p.Service.Name == "https" || p.ID == "443" || p.ID == "8443" {
				webTargets = append(webTargets, "https://"+domain+":"+p.ID)
			}
		}
	}

	// Trigger directory busting concurrently if web services were discovered
	if len(webTargets) > 0 {
		go busting(wordlistPath, webTargets, dirTask)
	} else {
		dirTask.Logf("[-] No HTTP/HTTPS ports detected; skipping directory busting.\n")
		dirTask.SetStatus("SKIPPED")
	}

	if len(ports) == 0 {
		nmapTask.Logf("[-] No open ports found.\n")
		nmapTask.SetStatus("DONE")
		return
	}

	// Step 2: Targeted deep service & default script scan (-sV -sC)
	portsString := strings.Join(ports, ",")
	nmapTask.Logf("\n[*] Open ports: %s\n", portsString)
	nmapTask.SetStatus("RUNNING (Deep Scan)")

	deepCmd := exec.Command("nmap", "-sT", "-Pn", "-sV", "-sC", "-p", portsString, targetIP)
	nmapTask.Logf("[*] Running: %s\n\n", deepCmd.String())

	// Stream live stdout & stderr directly into nmapTask buffer
	deepCmd.Stdout = nmapTask
	deepCmd.Stderr = nmapTask

	if err := deepCmd.Run(); err != nil {
		nmapTask.Logf("\n[!] Deep scan failed: %v\n", err)
		nmapTask.SetStatus("ERROR")
		return
	}

	nmapTask.Logf("\n[+] Full scan complete.\n")
	nmapTask.SetStatus("DONE")
}
