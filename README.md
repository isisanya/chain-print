# chain-print

Print the TLS certificate chain for a host, one link per line, with the
expiry timestamp and the remaining days. Certificates are shown exactly as
the server sends them, so no local trust store is involved.

	go run . example.org:443
	go run . -format csv example.org:443

Install from source with:

	go install github.com/isisanya/chain-print@latest
