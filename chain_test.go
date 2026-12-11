package main

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/csv"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC)

func fixture() []*x509.Certificate {
	leaf := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "example.org"},
		Issuer:    pkix.Name{CommonName: "Test Intermediate"},
		NotBefore: testNow.AddDate(0, -1, 0),
		NotAfter:  testNow.AddDate(0, 1, 0),
		DNSNames:  []string{"example.org"},
	}
	root := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "Test Root"},
		Issuer:    pkix.Name{CommonName: "Test Root"},
		NotBefore: testNow.AddDate(-2, 0, 0),
		NotAfter:  testNow.AddDate(2, 0, 0),
	}
	return []*x509.Certificate{leaf, root}
}

func TestBuildLinks(t *testing.T) {
	links := BuildLinks(fixture())
	if len(links) != 2 {
		t.Fatalf("len(links) = %d, want 2", len(links))
	}
	if links[0].Depth != 0 || links[1].Depth != 1 {
		t.Fatalf("depths = %d, %d, want 0, 1", links[0].Depth, links[1].Depth)
	}
	if links[0].SelfSigned {
		t.Error("leaf reported as self-signed")
	}
	if !links[1].SelfSigned {
		t.Error("root not reported as self-signed")
	}
}

func TestDaysLeft(t *testing.T) {
	now := time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		notAfter time.Time
		want     int
	}{
		{"three days ahead", now.Add(72 * time.Hour), 3},
		{"two days past", now.Add(-48 * time.Hour), -2},
		{"same day", now.Add(6 * time.Hour), 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			link := Link{NotAfter: tc.notAfter}
			if got := link.DaysLeft(now); got != tc.want {
				t.Fatalf("DaysLeft = %d, want %d", got, tc.want)
			}
			if got := link.Expired(now); got != (tc.want < 0) {
				t.Fatalf("Expired = %v, want %v", got, tc.want < 0)
			}
		})
	}
}

func TestWriteCSV(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCSV(&buf, BuildLinks(fixture()), testNow); err != nil {
		t.Fatalf("WriteCSV: %v", err)
	}
	records, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("rows = %d, want 3", len(records))
	}
	if records[0][0] != "depth" || records[0][7] != "self_signed" {
		t.Fatalf("header = %v", records[0])
	}
	if !strings.Contains(records[1][1], "example.org") {
		t.Fatalf("subject cell = %q", records[1][1])
	}
	if records[1][6] != "false" || records[2][7] != "true" {
		t.Fatalf("unexpected flag cells: %v", records)
	}
}

func TestWriteTextMarksExpired(t *testing.T) {
	links := BuildLinks(fixture())
	links[0].NotAfter = testNow.Add(-time.Hour)
	var buf bytes.Buffer
	if err := WriteText(&buf, links, testNow); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	if !strings.Contains(buf.String(), "expired") {
		t.Fatalf("output missing expired marker:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "self-signed: yes") {
		t.Fatalf("output missing self-signed marker:\n%s", buf.String())
	}
}
