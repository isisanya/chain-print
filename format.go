package main

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"time"
)

// WriteText prints one block per chain link with expiry and remaining days.
func WriteText(w io.Writer, links []Link, now time.Time) error {
	for _, link := range links {
		state := "valid"
		if link.Expired(now) {
			state = "expired"
		}
		if _, err := fmt.Fprintf(w, "[%d] %s\n", link.Depth, link.Subject); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "    issuer: %s\n", link.Issuer); err != nil {
			return err
		}
		line := fmt.Sprintf("    expires: %s (%s, %d days left)\n",
			link.NotAfter.UTC().Format(time.RFC3339), state, link.DaysLeft(now))
		if _, err := fmt.Fprint(w, line); err != nil {
			return err
		}
		if link.SelfSigned {
			if _, err := fmt.Fprintln(w, "    self-signed: yes"); err != nil {
				return err
			}
		}
	}
	return nil
}

var csvHeader = []string{
	"depth", "subject", "issuer", "not_before",
	"not_after", "days_left", "expired", "self_signed",
}

// WriteCSV streams the chain as CSV rows, one row per link, with a header row
// suitable for spreadsheets and small exports.
func WriteCSV(w io.Writer, links []Link, now time.Time) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(csvHeader); err != nil {
		return err
	}
	for _, link := range links {
		row := []string{
			strconv.Itoa(link.Depth),
			link.Subject,
			link.Issuer,
			link.NotBefore.UTC().Format(time.RFC3339),
			link.NotAfter.UTC().Format(time.RFC3339),
			strconv.Itoa(link.DaysLeft(now)),
			strconv.FormatBool(link.Expired(now)),
			strconv.FormatBool(link.SelfSigned),
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
