package main

import (
	"fmt"
	"flag"
	"os"
	"strings"
	"net/http"
)


func openFile(path string) (words []string) {
	content, err := os.ReadFile(path);
	if err != nil {
		fmt.Println("File doesn't exist");
		os.Exit(1);
	}
	words = strings.Fields(string(content));
	return words;
}

func main() {
	path := flag.String("path", "commont.txt", "path of the word text");
	url := flag.String("url", "", "URL");
	flag.Parse();
	if *url == "" {
		fmt.Println("Enter the url");
		os.Exit(1);
	}
	words := openFile(*path);
	fmt.Println(words);
	for word := range words {
		resp, err := http.Get(*url+"/"+words[word]);
		if err != nil {
			fmt.Println("Error:", err);
		}
		defer resp.Body.Close();
		fmt.Println(*url+"/"+words[word]+"---->", resp.StatusCode);
	}

}
