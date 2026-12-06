// pqprobe is the reference end of every test.
//
//	pqprobe server <addr> <cert> <key>   reference TLS server: accepts every key-exchange group Go supports,
//	                                      prefers post-quantum ones, and answers each request with a JSON
//	                                      line saying what was negotiated and which groups the client offered.
//	pqprobe client <host:port> [ids]      reference TLS client for testing server images: offers Go's default
//	                                      groups, or only the comma-separated CurveIDs given, and prints JSON.
//
// The probe never decides a status. It only reports what the TLS stack negotiated.
package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
)

type report struct {
	Group   string   `json:"group"`
	Offered []string `json:"offered,omitempty"`
	TLS     string   `json:"tls"`
	Cipher  string   `json:"cipher"`
}

func names(ids []tls.CurveID) []string {
	out := make([]string, len(ids))
	for i, c := range ids {
		out[i] = c.String()
	}
	return out
}

func parseIDs(s string) []tls.CurveID {
	var out []tls.CurveID
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		n, err := strconv.ParseUint(f, 0, 16)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad CurveID", f)
			os.Exit(2)
		}
		out = append(out, tls.CurveID(n))
	}
	return out
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: pqprobe server <addr> <cert> <key> | pqprobe client <host:port> [ids]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "server":
		server(os.Args[2], os.Args[3], os.Args[4])
	case "client":
		ids := ""
		if len(os.Args) > 3 {
			ids = os.Args[3]
		}
		client(os.Args[2], ids)
	}
}

func server(addr, certFile, keyFile string) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var offered sync.Map // remote addr -> []string
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		// Every group Go supports. Go ignores the order and prefers post-quantum groups itself.
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024,
			tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			offered.Store(chi.Conn.RemoteAddr().String(), names(chi.SupportedCurves))
			return nil, nil
		},
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rep := report{Group: r.TLS.CurveID.String(), TLS: tls.VersionName(r.TLS.Version), Cipher: tls.CipherSuiteName(r.TLS.CipherSuite)}
		if o, ok := offered.Load(r.RemoteAddr); ok {
			rep.Offered = o.([]string)
		}
		b, _ := json.Marshal(rep)
		fmt.Println(string(b))
		w.Header().Set("Content-Type", "application/json")
		w.Write(b)
	})
	srv := &http.Server{Addr: addr, Handler: h, TLSConfig: cfg}
	fmt.Println("listening", addr)
	fmt.Fprintln(os.Stderr, srv.ListenAndServeTLS("", ""))
	os.Exit(1)
}

func client(addr, ids string) {
	cfg := &tls.Config{InsecureSkipVerify: true} // only key exchange is measured; see docs/methodology.md
	if ids != "" {
		cfg.CurvePreferences = parseIDs(ids)
	}
	c, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		fmt.Println("RESULT_ERR", err)
		return
	}
	defer c.Close()
	st := c.ConnectionState()
	b, _ := json.Marshal(report{Group: st.CurveID.String(), TLS: tls.VersionName(st.Version), Cipher: tls.CipherSuiteName(st.CipherSuite)})
	fmt.Println("RESULT", string(b))
}
