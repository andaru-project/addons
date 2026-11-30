// condition-fields prints the manifest's condition properties for HTTP and TCP rules, generated from the catalog.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/andaru-project/addons/haproxy/acl"
)

func main() {
	c, err := acl.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(map[string]any{"http": c.ConditionFields(acl.HTTP), "tcp": c.ConditionFields(acl.TCP)}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
