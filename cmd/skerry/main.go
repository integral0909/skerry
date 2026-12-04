// Command skerry is a DNS server (authoritative and recursive), a zone
// signer and a small query tool.
package main

import (
	"fmt"
	"io"
	"os"
)

const usage = `usage: skerry <command> [flags] [args]

commands:
  serve       run the DNS server from a config file
  query       send one query to a server (a small dig)
  resolve     resolve a name iteratively from the root and validate it
  sign        sign a zone file
  keygen      create a DNSSEC key pair
  check-zone  parse and check a zone file

Run "skerry <command> -h" for the flags of a command.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	var err error
	switch cmd {
	case "serve":
		err = cmdServe(rest, stdout, stderr)
	case "query":
		err = cmdQuery(rest, stdout, stderr)
	case "resolve":
		err = cmdResolve(rest, stdout, stderr)
	case "sign":
		err = cmdSign(rest, stdout, stderr)
	case "keygen":
		err = cmdKeygen(rest, stdout, stderr)
	case "check-zone":
		err = cmdCheckZone(rest, stdout, stderr)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "skerry: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	if err != nil {
		if err == errUsage {
			return 2
		}
		fmt.Fprintf(stderr, "skerry %s: %v\n", cmd, err)
		return 1
	}
	return 0
}
