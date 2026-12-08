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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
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
	Wire    *wire    `json:"wire,omitempty"`
}

// wire holds the raw bytes of the start of the connection, exactly as they crossed the socket, in both directions.
// harness/wire.py reads the handshake from these bytes with its own parser, independently of Go's TLS library,
// and the two answers must agree. Only the unencrypted start of the handshake is needed.
type wire struct {
	C2S string `json:"c2s"` // client to server, base64
	S2C string `json:"s2c"` // server to client, base64
}

const tapLimit = 12 << 10

// tapConn records the first bytes read from and written to a connection.
type tapConn struct {
	net.Conn
	mu       sync.Mutex
	in, out  []byte
}

func (t *tapConn) Read(b []byte) (int, error) {
	n, err := t.Conn.Read(b)
	t.mu.Lock()
	if room := tapLimit - len(t.in); room > 0 && n > 0 {
		t.in = append(t.in, b[:min(n, room)]...)
	}
	t.mu.Unlock()
	return n, err
}

func (t *tapConn) Write(b []byte) (int, error) {
	t.mu.Lock()
	if room := tapLimit - len(t.out); room > 0 {
		t.out = append(t.out, b[:min(len(b), room)]...)
	}
	t.mu.Unlock()
	return t.Conn.Write(b)
}

// snapshot returns (bytes the client sent, bytes the server sent), seen from either end.
func (t *tapConn) snapshot(isServer bool) *wire {
	t.mu.Lock()
	defer t.mu.Unlock()
	c2s, s2c := t.in, t.out
	if !isServer {
		c2s, s2c = t.out, t.in
	}
	return &wire{C2S: base64.StdEncoding.EncodeToString(c2s), S2C: base64.StdEncoding.EncodeToString(s2c)}
}

type tapListener struct {
	net.Listener
	conns *sync.Map
}

func (l tapListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	t := &tapConn{Conn: c}
	l.conns.Store(c.RemoteAddr().String(), t)
	return t, nil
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
		fmt.Fprintln(os.Stderr, "usage: pqprobe server <addr> <cert> <key> | pqprobe client <host:port> [ids] | pqprobe relay <addr> <upstream host:port>")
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
	case "relay":
		relay(os.Args[2], os.Args[3])
	}
}

// relay forwards each connection unchanged to upstream (a real server under test) and, when the connection ends,
// prints one JSON line with the bytes seen in both directions. It takes no part in TLS: the real client and the
// real server negotiate with each other, and harness/wire.py reads what they chose.
func relay(addr, upstream string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("relaying", addr, "->", upstream)
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			u, err := net.Dial("tcp", upstream)
			if err != nil {
				b, _ := json.Marshal(map[string]string{"from": c.RemoteAddr().String(), "error": err.Error()})
				fmt.Println("RELAY " + string(b))
				return
			}
			t := &tapConn{Conn: c} // reads = client to server, writes = server to client
			done := make(chan struct{}, 2)
			go func() { io.Copy(u, t); u.(*net.TCPConn).CloseWrite(); done <- struct{}{} }()
			go func() { io.Copy(t, u); done <- struct{}{} }()
			<-done
			<-done
			u.Close()
			b, _ := json.Marshal(map[string]any{"from": c.RemoteAddr().String(), "wire": t.snapshot(true)})
			fmt.Println("RELAY " + string(b))
		}(c)
	}
}

func server(addr, certFile, keyFile string) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var offered sync.Map // remote addr -> []string
	var taps sync.Map    // remote addr -> *tapConn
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
		if t, ok := taps.Load(r.RemoteAddr); ok {
			rep.Wire = t.(*tapConn).snapshot(true)
			taps.Delete(r.RemoteAddr)
		}
		b, _ := json.Marshal(rep)
		fmt.Println(rep.Group, r.RemoteAddr)
		w.Header().Set("Content-Type", "application/json")
		// An explicit length keeps the body unchunked: the simple test clients read it as one line.
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		w.Write(b)
	})
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	srv := &http.Server{Handler: h}
	fmt.Println("listening", addr)
	fmt.Fprintln(os.Stderr, srv.Serve(tls.NewListener(tapListener{ln, &taps}, cfg)))
	os.Exit(1)
}

func client(addr, ids string) {
	cfg := &tls.Config{InsecureSkipVerify: true} // only key exchange is measured; see docs/methodology.md
	if ids != "" {
		cfg.CurvePreferences = parseIDs(ids)
	}
	host, _, _ := net.SplitHostPort(addr)
	cfg.ServerName = host
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		fmt.Println("RESULT_ERR", err)
		return
	}
	t := &tapConn{Conn: raw}
	c := tls.Client(t, cfg)
	defer c.Close()
	if err := c.Handshake(); err != nil {
		fmt.Println("RESULT_ERR", err)
		return
	}
	st := c.ConnectionState()
	b, _ := json.Marshal(report{Group: st.CurveID.String(), TLS: tls.VersionName(st.Version), Cipher: tls.CipherSuiteName(st.CipherSuite),
		Wire: t.snapshot(false)})
	fmt.Println("RESULT", string(b))
}
