package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

const usageText = `usage: chain [flags] host[:port]

Print the TLS certificate chain for a host with expiry per link.`

func run(args []string, stdout, stderr io.Writer, now time.Time) int {
	fs := flag.NewFlagSet("chain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text or csv")
	timeout := fs.Duration("timeout", 5*time.Second, "dial timeout")
	fs.Usage = func() {
		fmt.Fprintln(stderr, usageText)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *format != "text" && *format != "csv" {
		fmt.Fprintf(stderr, "chain: unknown format %q\n", *format)
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	certs, err := FetchChain(fs.Arg(0), *timeout)
	if err != nil {
		fmt.Fprintf(stderr, "chain: %v\n", err)
		return 1
	}
	links := BuildLinks(certs)
	var writeErr error
	if *format == "csv" {
		writeErr = WriteCSV(stdout, links, now)
	} else {
		writeErr = WriteText(stdout, links, now)
	}
	if writeErr != nil {
		fmt.Fprintf(stderr, "chain: %v\n", writeErr)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now()))
}
