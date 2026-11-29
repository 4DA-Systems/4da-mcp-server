// SPDX-License-Identifier: Apache-2.0
// Round 39 (A4): the oracle of bench/hook-diff/go-order.mjs: go/version.Compare on each line's pair.

package main

import (
	"bufio"
	"fmt"
	"go/version"
	"os"
	"strings"
)

// Reads lines "a b" and prints version.Compare("go"+a, "go"+b) for each.
func main() {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 2 {
			fmt.Fprintln(w, "?")
			continue
		}
		a, b := "go"+f[0], "go"+f[1]
		if !version.IsValid(a) || !version.IsValid(b) {
			fmt.Fprintln(w, "invalid")
			continue
		}
		fmt.Fprintln(w, version.Compare(a, b))
	}
}
