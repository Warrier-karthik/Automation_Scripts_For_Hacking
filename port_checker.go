package main

import (
	"fmt"
	"os/exec"
	"flag"
	"net"
	"os"
	"encoding/xml"
	"strings"
)

type Run struct {
	Ports []struct{
		ID string `xml:"portid,attr"`
		State struct {
			State string `xml:"state,attr"`
		} `xml:"state"`
	} `xml:"host>ports>port"`
}

func main() {
	domain := flag.String("d", "", "Domain of the webiste we are going to scan");
	flag.Parse()
	ips, err := net.LookupHost(*domain);
	var ports []string;
	if (err != nil) {
		fmt.Println(err);
		os.Exit(1);
	}
	
	cmd := exec.Command("nmap", "-sT", "-Pn", "-p-", "-T4", "--open", "-oX", "-",  ips[0]);

	fmt.Printf(cmd.String())
	open, err := cmd.Output();
	if (err != nil) {
		fmt.Println("Cannot run this command");
		fmt.Println(err);
		os.Exit(1);
	}
	var run Run
	xml.Unmarshal(open, &run);
	for _, p := range run.Ports {
		if p.State.State == "open" {
			ports = append(ports, p.ID);
		}
	}
	ports_string := strings.Join(ports, ",");
	fmt.Println("porst=",ports_string);
	cmd = exec.Command("nmap", "-sT", "-Pn", "-sV", "-sC", "-p", ports_string, ips[0]);
	fmt.Printf(cmd.String())
	fullscan, err := cmd.Output();
	if (err != nil) {
		fmt.Println(err);
		fmt.Println("cannot run the full script");
		os.Exit(1);
	}
	fmt.Println(string(fullscan));
}
