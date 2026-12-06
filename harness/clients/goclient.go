package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

func main() {
	cfg := &tls.Config{InsecureSkipVerify: true} // only the key exchange is measured
	// PQ_SETTING: comma-separated numeric CurveIDs, the same as listing tls.CurveID constants in CurvePreferences.
	for _, f := range strings.Split(os.Getenv("PQ_SETTING"), ",") {
		if f = strings.TrimSpace(f); f != "" {
			n, err := strconv.ParseUint(f, 0, 16)
			if err != nil {
				fmt.Println("RESULT_ERR bad CurveID", f)
				return
			}
			cfg.CurvePreferences = append(cfg.CurvePreferences, tls.CurveID(n))
		}
	}
	c := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
	r, err := c.Get(os.Getenv("TARGET"))
	if err != nil {
		fmt.Println("RESULT_ERR", err)
		return
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	fmt.Println("RESULT", strings.TrimSpace(string(b)))
}
