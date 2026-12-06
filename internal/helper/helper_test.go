// SPDX-License-Identifier: GPL-3.0-or-later

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"pipe/internal/clientctl"
	"pipe/internal/config"
	"pipe/internal/link"
	"pipe/internal/logring"
	"pipe/internal/sysdns"
	"pipe/internal/version"
)

func testProfile() link.Profile {
	p := link.Profile{Host: "example.test", Name: "phone", CDN: "cdn.example.test", WSPath: "/ws"}
	p.Seed[0], p.PublicKey[31] = 7, 9
	return p
}

func testOptions(t *testing.T) clientctl.Options {
	t.Helper()
	return clientctl.Options{
		Profile: testProfile(), Mode: "smart", Tier: "auto", IPv6: true,
		Rules:  []config.Rule{{Field: "domain_suffix", Match: "example.com", Action: "direct"}},
		Listen: "127.0.0.1:7890", LogLevel: "info",
	}
}

type fakeSession struct {
	mu          sync.Mutex
	started     *clientctl.Options
	stops       int
	mode        string
	tier        string
	relayState  string
	gate        chan struct{} // when set, Start blocks until it is closed
	startProbes func()
	dns         func() []netip.AddrPort
	onStop      func()
	stopOnMode  bool
	applyOff    bool
	uplink      string
}

type fakeSystemDNS struct {
	mu        sync.Mutex
	calls     []string
	onSet     func() error
	onRestore func()
	onRepair  func()
}

func (d *fakeSystemDNS) call(name string) error {
	d.mu.Lock()
	d.calls = append(d.calls, name)
	d.mu.Unlock()
	return nil
}
func (d *fakeSystemDNS) Set() error {
	_ = d.call("set")
	if d.onSet != nil {
		return d.onSet()
	}
	return nil
}
func (d *fakeSystemDNS) Restore() error {
	if d.onRestore != nil {
		d.onRestore()
	}
	return d.call("restore")
}
func (d *fakeSystemDNS) Repair() error {
	if d.onRepair != nil {
		d.onRepair()
	}
	return d.call("repair")
}
func (d *fakeSystemDNS) Servers() []netip.AddrPort {
	return []netip.AddrPort{netip.MustParseAddrPort("192.168.1.1:53")}
}
func (d *fakeSystemDNS) recorded() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.calls...)
}

func (f *fakeSession) StartWithReady(o clientctl.Options, ready func() error) error {
	if f.gate != nil {
		<-f.gate
	}
	f.mu.Lock()
	f.started = &o
	f.mu.Unlock()
	if ready != nil {
		if err := ready(); err != nil {
			_ = f.Stop()
			return err
		}
	}
	if f.startProbes != nil {
		f.startProbes()
	}
	return nil
}
func (f *fakeSession) Apply(o clientctl.Options) error {
	f.mu.Lock()
	applyOff := f.applyOff
	f.mu.Unlock()
	if applyOff {
		return nil
	}
	return f.StartWithReady(o, nil)
}
func (f *fakeSession) Stop() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.started != nil {
		f.stops++
	}
	f.started = nil
	return nil
}
func (f *fakeSession) Status() clientctl.Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.started == nil {
		return clientctl.Status{State: clientctl.StateOff}
	}
	relay, _ := config.ParseRelay(f.started.Relay, f.started.Profile.Host)
	status := clientctl.Status{
		State: clientctl.StateOn, Profile: f.started.Profile.Name, Mode: f.started.Mode,
		Relay: relay.Host,
	}
	if status.Relay != "" {
		status.RelayState = f.relayState
	}
	return status
}
func (f *fakeSession) SetMode(m string) error {
	f.mu.Lock()
	f.mode = m
	if f.stopOnMode {
		f.started = nil
	}
	f.mu.Unlock()
	return nil
}
func (f *fakeSession) SetTier(t string) error { f.mu.Lock(); f.tier = t; f.mu.Unlock(); return nil }
func (f *fakeSession) TestRoutes(context.Context) map[string]clientctl.RouteLatency {
	return map[string]clientctl.RouteLatency{"fast": {Ms: 12, OK: true}}
}
func (f *fakeSession) DefaultInterface() string { return f.uplink }
func (f *fakeSession) SetLANDNSServers(provider func() []netip.AddrPort) {
	f.mu.Lock()
	f.dns = provider
	f.mu.Unlock()
}
func (f *fakeSession) SetOnStopped(callback func()) {
	f.mu.Lock()
	f.onStop = callback
	f.mu.Unlock()
}
func (f *fakeSession) endUnexpectedly() {
	f.mu.Lock()
	f.started = nil
	callback := f.onStop
	f.mu.Unlock()
	if callback != nil {
		callback()
	}
}
func (f *fakeSession) running() bool  { f.mu.Lock(); defer f.mu.Unlock(); return f.started != nil }
func (f *fakeSession) stopCount() int { f.mu.Lock(); defer f.mu.Unlock(); return f.stops }

type rig struct {
	sock string
	ses  *fakeSession
	ring *logring.Ring
}

func startServer(t *testing.T, mutate func(*ServeOptions)) rig {
	t.Helper()
	dir, err := os.MkdirTemp("", "ph")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if os.Getuid() != 0 {
		old := chownSocket
		chownSocket = func(string, int, int) error { return nil } // fake owners, no root
		t.Cleanup(func() { chownSocket = old })
	}
	r := rig{sock: filepath.Join(dir, "h.sock"), ses: &fakeSession{}, ring: logring.New(50)}
	opts := ServeOptions{Socket: r.sock, OwnerUID: os.Getuid(), Version: "1.2.3", Logs: r.ring, Session: r.ses,
		FirstHold: 150 * time.Millisecond, LastHold: 150 * time.Millisecond}
	if mutate != nil {
		mutate(&opts)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, opts) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Serve did not return")
		}
	})
	for i := 0; i < 200; i++ {
		if c, err := net.Dial("unix", r.sock); err == nil {
			c.Close()
			return r
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("server did not start")
	return r
}

func rawCall(t *testing.T, sock string, line string) Response {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write([]byte(line))
	var resp Response
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for {
		n, err := c.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil || (len(buf) > 0 && buf[len(buf)-1] == '\n') {
			break
		}
	}
	if err := json.Unmarshal(buf, &resp); err != nil {
		t.Fatalf("bad response %q: %v", buf, err)
	}
	return resp
}

func call(t *testing.T, sock, method string, params any) Response {
	t.Helper()
	req := Request{Method: method}
	if params != nil {
		req.Params, _ = json.Marshal(params)
	}
	line, _ := json.Marshal(req)
	return rawCall(t, sock, string(line)+"\n")
}

func openHold(t *testing.T, sock string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte(`{"method":"hold"}` + "\n"))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	if n, err := c.Read(buf); err != nil || !strings.Contains(string(buf[:n]), "result") {
		t.Fatalf("hold answer %q %v", buf[:n], err)
	}
	c.SetReadDeadline(time.Time{})
	return c
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// ---- wire ----

func TestOptionsRoundTrip(t *testing.T) {
	in := testOptions(t)
	wire, err := EncodeOptions(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(wire.Rules) != 1 || wire.Rules[0] != "suffix:example.com -> direct" {
		t.Fatalf("rules %v", wire.Rules)
	}
	out, err := DecodeOptions(wire)
	if err != nil {
		t.Fatal(err)
	}
	in.TUN, in.TUNOnly = true, true
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("round trip differs:\n%+v\n%+v", in, out)
	}
	// Empty fields take their defaults and TUN is always on.
	wire.Mode, wire.Tier, wire.Listen, wire.LogLevel = "", "", "", ""
	out, err = DecodeOptions(wire)
	if err != nil || !out.TUN || out.Mode != "smart" || out.Tier != "auto" || out.Listen != config.DefaultListen || out.LogLevel != "warn" {
		t.Fatalf("defaults: %+v %v", out, err)
	}
}

func TestDecodeRefusals(t *testing.T) {
	good, _ := EncodeOptions(testOptions(t))
	many := make([]string, 501)
	for i := range many {
		many[i] = "example.com -> direct"
	}
	cases := map[string]func(*SessionOptions){
		"bad link":      func(s *SessionOptions) { s.Link = "https://example.com" },
		"empty link":    func(s *SessionOptions) { s.Link = "" },
		"bad mode":      func(s *SessionOptions) { s.Mode = "turbo" },
		"bad tier":      func(s *SessionOptions) { s.Tier = "warp" },
		"too many":      func(s *SessionOptions) { s.Rules = many },
		"long rule":     func(s *SessionOptions) { s.Rules = []string{strings.Repeat("a", 2000) + ".com -> direct"} },
		"bad rule":      func(s *SessionOptions) { s.Rules = []string{"nonsense"} },
		"public listen": func(s *SessionOptions) { s.Listen = "0.0.0.0:7890" },
		"name listen":   func(s *SessionOptions) { s.Listen = "localhost:7890" },
		"low port":      func(s *SessionOptions) { s.Listen = "127.0.0.1:80" },
		"high port":     func(s *SessionOptions) { s.Listen = "127.0.0.1:65536" },
		"no port":       func(s *SessionOptions) { s.Listen = "127.0.0.1" },
		"log level":     func(s *SessionOptions) { s.LogLevel = "trace" },
	}
	for name, mutate := range cases {
		s := good
		mutate(&s)
		if _, err := DecodeOptions(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	s := good
	s.Rules = many[:500]
	if _, err := DecodeOptions(s); err != nil {
		t.Errorf("500 rules refused: %v", err)
	}
}

// ---- server ----

func TestServerRoundTrips(t *testing.T) {
	r := startServer(t, nil)
	var hello struct {
		Version  string `json:"version"`
		Protocol int    `json:"protocol"`
	}
	resp := call(t, r.sock, "hello", nil)
	json.Unmarshal(resp.Result, &hello)
	if hello.Version != "1.2.3" || hello.Protocol != ProtocolVersion {
		t.Fatalf("hello %s", resp.Result)
	}
	wire, _ := EncodeOptions(testOptions(t))
	hold := openHold(t, r.sock)
	defer hold.Close()
	resp = call(t, r.sock, "start", wire)
	var st clientctl.Status
	json.Unmarshal(resp.Result, &st)
	if resp.Error != "" || st.State != clientctl.StateOn || !r.ses.started.TUN {
		t.Fatalf("start: %+v %+v", resp, st)
	}
	resp = call(t, r.sock, "status", nil)
	json.Unmarshal(resp.Result, &st)
	if st.Profile != "phone" {
		t.Fatalf("status %s", resp.Result)
	}
	if resp = call(t, r.sock, "setMode", map[string]string{"mode": "global"}); resp.Error != "" || r.ses.mode != "global" {
		t.Fatalf("setMode %+v", resp)
	}
	if resp = call(t, r.sock, "setTier", map[string]string{"tier": "fast"}); resp.Error != "" || r.ses.tier != "fast" {
		t.Fatalf("setTier %+v", resp)
	}
	if resp = call(t, r.sock, "setMode", map[string]string{"mode": "x"}); resp.Error == "" {
		t.Fatal("bad mode accepted")
	}
	if resp = call(t, r.sock, "testRoutes", nil); !strings.Contains(string(resp.Result), `"fast"`) {
		t.Fatalf("testRoutes %+v", resp)
	}
	r.ring.Add("info", "engine", "hello world")
	resp = call(t, r.sock, "logs", map[string]int{"after": 0, "limit": 10})
	var logs struct {
		Entries []logring.Entry `json:"entries"`
		Next    uint64          `json:"next"`
	}
	json.Unmarshal(resp.Result, &logs)
	if len(logs.Entries) != 1 || logs.Entries[0].Source != "engine" || logs.Next != 1 {
		t.Fatalf("logs %s", resp.Result)
	}
	if resp = call(t, r.sock, "stop", nil); resp.Error != "" || r.ses.running() {
		t.Fatalf("stop %+v", resp)
	}
}

func TestServerRefusals(t *testing.T) {
	r := startServer(t, nil)
	good, _ := EncodeOptions(testOptions(t))
	bad := good
	bad.Link = "nope"
	pub := good
	pub.Listen = "0.0.0.0:7890"
	pub2 := good
	pub2.Rules = make([]string, 501)
	for name, resp := range map[string]Response{
		"invalid link": call(t, r.sock, "start", bad),
		"non-loopback": call(t, r.sock, "start", pub),
		"many rules":   call(t, r.sock, "apply", pub2),
		"unknown":      call(t, r.sock, "reboot", nil),
		"not json":     rawCall(t, r.sock, "garbage\n"),
		"oversized":    rawCall(t, r.sock, `{"method":"`+strings.Repeat("a", maxRequestLine+10)+"\"}\n"),
	} {
		if resp.Error == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	if r.ses.running() {
		t.Fatal("a refused request started a session")
	}
}

func TestPeerCheck(t *testing.T) {
	var peer int
	var mu sync.Mutex
	r := startServer(t, func(o *ServeOptions) {
		o.OwnerUID = 4242
		o.PeerUID = func(*net.UnixConn) (int, error) { mu.Lock(); defer mu.Unlock(); return peer, nil }
	})
	for _, tc := range []struct {
		uid    int
		refuse bool
	}{{4242, false}, {0, false}, {1000, true}, {4243, true}} {
		mu.Lock()
		peer = tc.uid
		mu.Unlock()
		resp := call(t, r.sock, "hello", nil)
		if refused := resp.Error == msgOtherUser; refused != tc.refuse || (!tc.refuse && resp.Error != "") {
			t.Errorf("uid %d: %+v", tc.uid, resp)
		}
	}
	// A refused peer cannot start a session either.
	mu.Lock()
	peer = 1000
	mu.Unlock()
	wire, _ := EncodeOptions(testOptions(t))
	if resp := call(t, r.sock, "start", wire); resp.Error != msgOtherUser || r.ses.running() {
		t.Fatalf("stranger started a session: %+v", resp)
	}
}

// The real kernel lookup, both ways: it reports our own uid, so an owner
// record of another user is refused unless we are root.
func TestRealPeerCredentials(t *testing.T) {
	other := os.Getuid() + 1000
	r := startServer(t, func(o *ServeOptions) { o.OwnerUID = other })
	c, err := net.Dial("unix", r.sock)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	resp := call(t, r.sock, "hello", nil)
	if os.Getuid() == 0 {
		if resp.Error != "" {
			t.Fatalf("root refused: %+v", resp)
		}
	} else if resp.Error != msgOtherUser {
		t.Fatalf("other user's helper answered: %+v", resp)
	}
	own := startServer(t, nil) // OwnerUID is our own uid
	if resp := call(t, own.sock, "hello", nil); resp.Error != "" {
		t.Fatalf("owner refused: %+v", resp)
	}
}

func TestSocketSetup(t *testing.T) {
	r := startServer(t, nil)
	fi, err := os.Stat(r.sock)
	if err != nil || fi.Mode().Perm() != 0o600 || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket: %v %v", fi, err)
	}
	// A regular file in the way is not removed.
	file := filepath.Join(t.TempDir(), "x")
	os.WriteFile(file, []byte("keep"), 0o600)
	err = Serve(context.Background(), ServeOptions{Socket: file, OwnerUID: os.Getuid(), Session: &fakeSession{}})
	if err == nil {
		t.Fatal("served over a regular file")
	}
	if b, _ := os.ReadFile(file); string(b) != "keep" {
		t.Fatal("file was touched")
	}
	// A stale socket is replaced.
	stale := filepath.Join(t.TempDir(), "s.sock")
	l, _ := net.Listen("unix", stale)
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ServeOptions{Socket: stale, OwnerUID: os.Getuid(), Session: &fakeSession{}})
	}()
	waitFor(t, "stale socket replaced", func() bool {
		c, err := net.Dial("unix", stale)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(stale); err == nil {
		t.Fatal("socket left behind")
	}
}

func TestStatusAnswersDuringStart(t *testing.T) {
	r := startServer(t, nil)
	r.ses.gate = make(chan struct{})
	wire, _ := EncodeOptions(testOptions(t))
	started := make(chan Response, 1)
	go func() { started <- call(t, r.sock, "start", wire) }()
	time.Sleep(100 * time.Millisecond)
	if resp := call(t, r.sock, "status", nil); resp.Error != "" {
		t.Fatalf("status blocked or failed: %+v", resp)
	}
	close(r.ses.gate)
	if resp := <-started; resp.Error != "" {
		t.Fatalf("start: %+v", resp)
	}
}

func TestLease(t *testing.T) {
	r := startServer(t, nil)
	wire, _ := EncodeOptions(testOptions(t))

	// No hold ever arrives: the session stops after the first-hold wait.
	call(t, r.sock, "start", wire)
	if !r.ses.running() {
		t.Fatal("not running after start")
	}
	waitFor(t, "stop without a hold", func() bool { return !r.ses.running() })

	// A hold keeps it alive past both waits; closing it stops the session.
	hold := openHold(t, r.sock)
	call(t, r.sock, "start", wire)
	time.Sleep(450 * time.Millisecond)
	if !r.ses.running() {
		t.Fatal("stopped while held")
	}
	hold.Close()
	waitFor(t, "stop after the hold closed", func() bool { return !r.ses.running() })

	// A second hold taken before the grace period ends keeps it running.
	h1 := openHold(t, r.sock)
	call(t, r.sock, "start", wire)
	h1.Close()
	h2 := openHold(t, r.sock)
	time.Sleep(400 * time.Millisecond)
	if !r.ses.running() {
		t.Fatal("stopped although a hold was open")
	}
	h2.Close()
	waitFor(t, "stop after the last hold", func() bool { return !r.ses.running() })

	// An explicit stop is not followed by a second stop from the timer.
	call(t, r.sock, "start", wire)
	before := r.ses.stopCount()
	call(t, r.sock, "stop", nil)
	time.Sleep(350 * time.Millisecond)
	if r.ses.stopCount() != before+1 {
		t.Fatalf("stops: %d -> %d", before, r.ses.stopCount())
	}
}

func TestServeStopsSessionOnExit(t *testing.T) {
	ses := &fakeSession{}
	sock := filepath.Join(t.TempDir(), "s.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ServeOptions{Socket: sock, OwnerUID: os.Getuid(), Session: ses, FirstHold: time.Hour})
	}()
	waitFor(t, "socket", func() bool { _, err := os.Stat(sock); return err == nil })
	wire, _ := EncodeOptions(testOptions(t))
	call(t, sock, "start", wire)
	hold := openHold(t, sock)
	defer hold.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if ses.running() {
		t.Fatal("session survived shutdown")
	}
}

func TestHelperSystemDNSLifecycle(t *testing.T) {
	dns := &fakeSystemDNS{}
	ses := &fakeSession{}
	opts := ServeOptions{Session: ses, DNS: dns, FirstHold: time.Hour, LastHold: time.Hour}
	prepareSystemDNS(&opts)
	repairSystemDNS(opts.DNS)
	if got := dns.recorded(); !reflect.DeepEqual(got, []string{"repair"}) {
		t.Fatalf("startup DNS repair: %v", got)
	}
	ses.mu.Lock()
	provider := ses.dns
	ses.mu.Unlock()
	if provider == nil || !reflect.DeepEqual(provider(), dns.Servers()) {
		t.Fatal("helper did not pass the system DNS provider to its session")
	}
	s := &server{opts: opts}
	wire, _ := EncodeOptions(testOptions(t))
	params, _ := json.Marshal(wire)
	start := func() {
		t.Helper()
		if _, errText := s.dispatch(context.Background(), Request{Method: "start", Params: params}); errText != "" {
			t.Fatal(errText)
		}
	}
	start()
	if got := dns.recorded(); !reflect.DeepEqual(got, []string{"repair", "repair", "set"}) {
		t.Fatalf("DNS was not set after TUN start: %v", got)
	}
	if _, errText := s.dispatch(context.Background(), Request{Method: "stop"}); errText != "" {
		t.Fatal(errText)
	}
	if got := dns.recorded(); !reflect.DeepEqual(got, []string{"repair", "repair", "set", "restore"}) {
		t.Fatalf("DNS was not restored on stop: %v", got)
	}
	start()
	s.lmu.Lock()
	gen := s.gen
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.lmu.Unlock()
	s.expire(gen)
	if got := dns.recorded(); !reflect.DeepEqual(got, []string{"repair", "repair", "set", "restore", "repair", "set", "restore"}) {
		t.Fatalf("DNS was not restored at lease expiry: %v", got)
	}
	start()
	s.shutdown()
	if got := dns.recorded(); !reflect.DeepEqual(got, []string{"repair", "repair", "set", "restore", "repair", "set", "restore", "repair", "set", "restore"}) {
		t.Fatalf("DNS was not restored on helper shutdown: %v", got)
	}
}

func TestHelperSetsDNSBeforeStartupProbes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		setErr error
		calls  []string
	}{
		{"success", nil, []string{"repair", "set", "probe", "restore"}},
		{"failed set", errors.New("set failed"), []string{"repair", "set", "repair"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ses := &fakeSession{}
			dns := &fakeSystemDNS{
				onSet: func() error {
					if !ses.running() {
						t.Error("DNS was set before the engine started")
					}
					return tc.setErr
				},
				onRestore: func() {
					if ses.running() {
						t.Error("DNS was restored before the engine closed")
					}
				},
			}
			ses.startProbes = func() { _ = dns.call("probe") }
			s := &server{opts: ServeOptions{Session: ses, DNS: dns, FirstHold: time.Hour}}
			defer s.disarmLease()
			wire, err := EncodeOptions(testOptions(t))
			if err != nil {
				t.Fatal(err)
			}
			params, err := json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			_, errText := s.dispatch(t.Context(), Request{Method: "start", Params: params})
			if tc.setErr != nil {
				if errText != "Could not set system DNS: set failed" {
					t.Fatalf("start error %q", errText)
				}
			} else {
				if errText != "" {
					t.Fatal(errText)
				}
				if _, errText := s.dispatch(t.Context(), Request{Method: "stop"}); errText != "" {
					t.Fatal(errText)
				}
			}
			if got := dns.recorded(); !reflect.DeepEqual(got, tc.calls) {
				t.Fatalf("calls %v, want %v", got, tc.calls)
			}
			s.lmu.Lock()
			armed := s.active
			s.lmu.Unlock()
			if armed || ses.running() || s.dnsTUN.Load() {
				t.Fatal("engine, DNS override, or lease survived shutdown")
			}
		})
	}
}

func TestHelperApplyWithoutTUNRestoresDNS(t *testing.T) {
	dns := &fakeSystemDNS{}
	s := &server{opts: ServeOptions{DNS: dns}}
	s.dnsTUN.Store(true)
	if err := s.cleanupDNSContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := dns.recorded(); !reflect.DeepEqual(got, []string{"restore"}) || s.dnsTUN.Load() {
		t.Fatalf("DNS state after non-TUN apply: %v, dnsTUN=%v", got, s.dnsTUN.Load())
	}
}

func TestHelperSetModeLossRestoresDNS(t *testing.T) {
	dns := &fakeSystemDNS{}
	ses := &fakeSession{}
	s := &server{opts: ServeOptions{Session: ses, DNS: dns, FirstHold: time.Hour, LastHold: time.Hour}}
	opts := testOptions(t)
	opts.TUN = true
	wire, _ := EncodeOptions(opts)
	params, _ := json.Marshal(wire)
	if _, errText := s.dispatch(context.Background(), Request{Method: "start", Params: params}); errText != "" {
		t.Fatal(errText)
	}
	ses.mu.Lock()
	ses.stopOnMode = true
	ses.mu.Unlock()
	mode, _ := json.Marshal(map[string]string{"mode": "global"})
	if _, errText := s.dispatch(context.Background(), Request{Method: "setMode", Params: mode}); errText != "" {
		t.Fatal(errText)
	}
	if got := dns.recorded(); !reflect.DeepEqual(got, []string{"repair", "set", "restore"}) {
		t.Fatalf("DNS after failed mode rebuild: %v", got)
	}
}

func TestHelperApplyDoesNotSetDNSWhenSessionIsOff(t *testing.T) {
	dns := &fakeSystemDNS{}
	ses := &fakeSession{applyOff: true}
	s := &server{opts: ServeOptions{Session: ses, DNS: dns, FirstHold: time.Hour}}
	s.dnsTUN.Store(true)
	opts := testOptions(t)
	opts.TUN = true
	wire, _ := EncodeOptions(opts)
	params, _ := json.Marshal(wire)
	if _, errText := s.dispatch(context.Background(), Request{Method: "apply", Params: params}); errText == "" {
		t.Fatal("off session accepted TUN apply")
	}
	if got := dns.recorded(); !reflect.DeepEqual(got, []string{"restore"}) || s.dnsTUN.Load() {
		t.Fatalf("DNS after applying to an off session: calls=%v dnsTUN=%v", got, s.dnsTUN.Load())
	}
}

func TestUnexpectedSessionStopHookRestoresDNS(t *testing.T) {
	dns := &fakeSystemDNS{}
	ses := &fakeSession{}
	opts := ServeOptions{Session: ses, DNS: dns, FirstHold: time.Hour, LastHold: time.Hour}
	prepareSystemDNS(&opts)
	repairSystemDNS(opts.DNS)
	s := &server{opts: opts}
	s.setSessionStopHook()
	if err := s.applyDNSForEpoch(s.currentDNSEpoch()); err != nil {
		t.Fatal(err)
	}
	s.armLease()
	s.lmu.Lock()
	gen := s.gen
	s.lmu.Unlock()
	ses.endUnexpectedly()
	waitFor(t, "DNS restore after unexpected stop", func() bool {
		return reflect.DeepEqual(dns.recorded(), []string{"repair", "repair", "set", "restore"})
	})
	s.lmu.Lock()
	active := s.active
	s.lmu.Unlock()
	if active {
		t.Fatal("unexpected session stop left its lease armed")
	}
	s.expire(gen)
	time.Sleep(20 * time.Millisecond)
	if got := dns.recorded(); !reflect.DeepEqual(got, []string{"repair", "repair", "set", "restore"}) {
		t.Fatalf("unexpected stop was not disarmed: %v", got)
	}
}

// A start that takes the lock before a late stop hook keeps its DNS and lease.
func TestLateSessionStopHookKeepsANewSession(t *testing.T) {
	dns := &fakeSystemDNS{}
	ses := &fakeSession{}
	opts := ServeOptions{Session: ses, DNS: dns, FirstHold: time.Hour, LastHold: time.Hour}
	prepareSystemDNS(&opts)
	repairSystemDNS(opts.DNS)
	s := &server{opts: opts}
	if err := s.applyDNSForEpoch(s.currentDNSEpoch()); err != nil {
		t.Fatal(err)
	}
	s.armLease()
	ses.mu.Lock()
	ses.started = &clientctl.Options{}
	ses.mu.Unlock()
	s.sessionStopped()
	s.lmu.Lock()
	active := s.active
	s.lmu.Unlock()
	if got := dns.recorded(); !active || !reflect.DeepEqual(got, []string{"repair", "repair", "set"}) {
		t.Fatalf("late stop hook undid a live session: lease=%v dns=%v", active, got)
	}
}

// ---- install files ----

func TestRenderPlist(t *testing.T) {
	got := RenderPlist("/Library/PrivilegedHelperTools/io.pipe.helper")
	for _, want := range []string{
		"<key>Label</key>\n\t<string>io.pipe.helper</string>",
		"<string>/Library/PrivilegedHelperTools/io.pipe.helper</string>\n\t\t<string>helper</string>\n\t\t<string>run</string>",
		"<key>RunAtLoad</key>\n\t<true/>", "<key>KeepAlive</key>\n\t<true/>",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("plist lacks %q:\n%s", want, got)
		}
	}
	if !strings.Contains(RenderPlist("/a&b/<x>"), "/a&amp;b/&lt;x&gt;") {
		t.Error("plist does not escape")
	}
}

func TestRenderUnit(t *testing.T) {
	got := RenderUnit("/usr/local/lib/pipe/pipe-helper")
	for _, want := range []string{
		"ExecStart=/usr/local/lib/pipe/pipe-helper helper run\n", "Restart=always\n", "RestartSec=2\n",
		"RuntimeDirectory=pipe-helper\n", "RuntimeDirectoryPreserve=yes\n", "NoNewPrivileges=yes\n", "ProtectHome=yes\n", "PrivateTmp=yes\n",
		"WantedBy=multi-user.target\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("unit lacks %q:\n%s", want, got)
		}
	}
}

func fakeEnv(t *testing.T) (env, *[]string, string) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "pipe")
	os.WriteFile(exe, []byte("binary"), 0o700)
	var cmds []string
	return env{
		paths: Paths{
			Binary:  filepath.Join(dir, "lib", "pipe-helper"),
			Service: filepath.Join(dir, "svc", "pipe-helper.service"),
			Owner:   filepath.Join(dir, "etc", "owner"),
			Socket:  filepath.Join(dir, "run", "helper.sock"),
		},
		svcctl: "ctl",
		exe:    func() (string, error) { return exe, nil },
		run: func(name string, args ...string) error {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			if len(args) > 0 && args[0] == "print" {
				return errors.New("Could not find service " + Label)
			}
			return nil
		},
		chown: func(*os.File) error { return nil },
	}, &cmds, dir
}

func TestInstallAndRemoveFiles(t *testing.T) {
	e, cmds, dir := fakeEnv(t)
	os.MkdirAll(filepath.Dir(e.paths.Service), 0o755)
	os.MkdirAll(filepath.Dir(e.paths.Socket), 0o755)
	os.WriteFile(e.paths.Socket, nil, 0o600)
	bystander := filepath.Join(dir, "etc", "other")
	if err := install(e, "linux", 1000); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(e.paths.Binary)
	if err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("binary: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(e.paths.Binary); string(b) != "binary" {
		t.Fatal("binary content")
	}
	if b, _ := os.ReadFile(e.paths.Owner); string(b) != "1000\n" {
		t.Fatalf("owner %q", b)
	}
	if b, _ := os.ReadFile(e.paths.Service); string(b) != RenderUnit(e.paths.Binary) {
		t.Fatal("unit content")
	}
	want := []string{"ctl daemon-reload", "ctl enable pipe-helper.service", "ctl restart pipe-helper.service"}
	if got := *cmds; !reflect.DeepEqual(got, want) {
		t.Fatalf("commands %v", *cmds)
	}
	if entries, _ := os.ReadDir(filepath.Dir(e.paths.Binary)); len(entries) != 1 {
		t.Fatalf("temp files left: %v", entries)
	}

	os.WriteFile(bystander, nil, 0o600)
	if err := remove(e, "linux"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{e.paths.Binary, e.paths.Service, e.paths.Owner, e.paths.Socket} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s remains", p)
		}
	}
	if _, err := os.Stat(bystander); err != nil {
		t.Fatal("removed something else")
	}
	os.Remove(bystander)
	// With the owner dir empty it goes too.
	install(e, "linux", 1000)
	remove(e, "linux")
	if _, err := os.Stat(filepath.Dir(e.paths.Owner)); err == nil {
		t.Fatal("empty owner dir remains")
	}
}

func TestInstallChecksInstalledHelperRelease(t *testing.T) {
	for _, tc := range []struct {
		name, installed string
		newer           bool
	}{
		{"newer", "9999.0.0-alpha", true},
		{"older", "0.0.1-alpha", false},
		{"same", version.Version, false},
		{"unmarked", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, cmds, _ := fakeEnv(t)
			if err := install(e, "linux", 1000); err != nil {
				t.Fatal(err)
			}
			prefix := strings.TrimSuffix(version.ReleaseIdentity, version.Version+"\x00")
			installed := "fixture installed helper"
			if tc.installed != "" {
				installed += prefix + tc.installed + "\x00"
			}
			if err := os.WriteFile(e.paths.Binary, []byte(installed), 0755); err != nil {
				t.Fatal(err)
			}
			*cmds = nil
			wantBinary, wantOwner := "binary", "1001\n"
			err := install(e, "linux", 1001)
			if tc.newer {
				if !errors.Is(err, ErrNewer) || len(*cmds) != 0 {
					t.Fatalf("downgrade returned %v and ran %v", err, *cmds)
				}
				wantBinary, wantOwner = installed, "1000\n"
			} else if err != nil {
				t.Fatalf("eligible install failed: %v", err)
			}
			for path, want := range map[string]string{e.paths.Binary: wantBinary, e.paths.Owner: wantOwner} {
				if got, err := os.ReadFile(path); err != nil || string(got) != want {
					t.Errorf("%s = %q, %v, want %q", path, got, err, want)
				}
			}
		})
	}
}

func TestInstallDarwinCommands(t *testing.T) {
	e, cmds, _ := fakeEnv(t)
	e.sleep = func(time.Duration) { t.Fatal("waited after finding the helper unloaded") }
	if err := install(e, "darwin", 501); err != nil {
		t.Fatal(err)
	}
	want := []string{"ctl print system/" + Label, "ctl bootout system/" + Label, "ctl print system/" + Label, "ctl bootstrap system " + e.paths.Service}
	if got := *cmds; !reflect.DeepEqual(got, want) {
		t.Fatalf("commands %v", *cmds)
	}
	if b, _ := os.ReadFile(e.paths.Service); string(b) != RenderPlist(e.paths.Binary) {
		t.Fatal("plist content")
	}
}

func TestInstallDarwinWaitsForBootout(t *testing.T) {
	e, cmds, _ := fakeEnv(t)
	e.bootoutPoll = 100 * time.Millisecond
	e.sleep = func(delay time.Duration) { *cmds = append(*cmds, "wait "+delay.String()) }
	run := e.run
	prints := 0
	e.run = func(name string, args ...string) error {
		err := run(name, args...)
		if args[0] == "print" {
			prints++
			if prints <= 3 {
				return nil
			}
		}
		return err
	}
	if err := install(e, "darwin", 501); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ctl print system/" + Label,
		"ctl bootout system/" + Label,
		"ctl print system/" + Label, "wait 100ms",
		"ctl print system/" + Label, "wait 100ms",
		"ctl print system/" + Label,
		"ctl bootstrap system " + e.paths.Service,
	}
	if got := *cmds; !reflect.DeepEqual(got, want) {
		t.Fatalf("bootout and bootstrap commands %v, want %v", got, want)
	}
}

func TestInstallDarwinRetriesTransientBootstrap(t *testing.T) {
	busy := errors.New("launchctl failed with exit status 16")
	for _, test := range []struct {
		name     string
		failures []error
		wantErr  error
	}{
		{"succeeds", []error{
			errors.New("Bootstrap failed: 5: Input/output error"),
			errors.New("Bootstrap failed: 37: Operation already in progress"),
			nil,
		}, nil},
		{"exhausts retries", []error{busy, busy, busy}, busy},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, cmds, _ := fakeEnv(t)
				e.darwinTimeout = time.Second
				e.sleep = func(delay time.Duration) {
					*cmds = append(*cmds, "wait "+delay.String())
					time.Sleep(delay)
				}
				run := e.run
				failures := test.failures
				e.run = func(name string, args ...string) error {
					err := run(name, args...)
					if args[0] != "bootstrap" {
						return err
					}
					if len(failures) == 0 {
						t.Fatal("bootstrap ran beyond the deadline")
					}
					err, failures = failures[0], failures[1:]
					return err
				}
				err := install(e, "darwin", 501)
				if !errors.Is(err, test.wantErr) || (test.wantErr != nil && !errors.Is(err, context.DeadlineExceeded)) {
					t.Fatalf("install returned %v, want %v before the deadline", err, test.wantErr)
				}
				bootstrap := "ctl bootstrap system " + e.paths.Service
				want := []string{
					"ctl print system/" + Label, "ctl bootout system/" + Label, "ctl print system/" + Label,
					bootstrap, "wait 200ms", bootstrap, "wait 400ms", bootstrap,
				}
				if test.wantErr != nil {
					want = append(want, "wait 400ms")
				}
				if got := *cmds; !reflect.DeepEqual(got, want) {
					t.Fatalf("bootstrap retry commands %v, want %v", got, want)
				}
			})
		})
	}
}

func TestInstallDarwinRetriesBootstrapPastThreeSeconds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, _ := fakeEnv(t)
		started := time.Now()
		var firstBootstrap time.Time
		var delays []time.Duration
		e.sleep = func(delay time.Duration) {
			delays = append(delays, delay)
			time.Sleep(delay)
		}
		e.runCtx = func(ctx context.Context, _ string, args ...string) (string, int, error) {
			if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(started.Add(darwinOpTimeout)) {
				t.Fatalf("%s used deadline %v, want a shared deadline %v", args[0], deadline, started.Add(darwinOpTimeout))
			}
			switch args[0] {
			case "print":
				return "", 113, errors.New("exit status 113")
			case "bootout":
				time.Sleep(time.Second)
			case "bootstrap":
				if firstBootstrap.IsZero() {
					firstBootstrap = time.Now()
				}
				if time.Since(firstBootstrap) < 5*time.Second {
					return "", 5, errors.New("exit status 5")
				}
			}
			return "", 0, nil
		}
		if err := install(e, "darwin", 501); err != nil {
			t.Fatal(err)
		}
		want := []time.Duration{200 * time.Millisecond, 400 * time.Millisecond, 800 * time.Millisecond,
			time.Second, time.Second, time.Second, time.Second}
		if !reflect.DeepEqual(delays, want) {
			t.Fatalf("bootstrap delays %v, want %v", delays, want)
		}
	})
}

func TestInstallDarwinStartsDeadlineAfterLockAndStaging(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, _ := fakeEnv(t)
		lock, err := acquireFileLock(opLockPath(e.paths.Socket))
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Unlock()
		started := time.Now()
		var firstCommand, firstBootstrap time.Time
		e.chown = func(*os.File) error {
			// Installing the binary, owner record, and plist takes nine seconds.
			time.Sleep(3 * time.Second)
			return nil
		}
		e.runCtx = func(ctx context.Context, _ string, args ...string) (string, int, error) {
			if firstCommand.IsZero() {
				firstCommand = time.Now()
				if firstCommand.Sub(started) < 16*time.Second {
					t.Error("launchctl ran before the lock wait and file staging finished")
				}
			}
			if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(firstCommand.Add(darwinOpTimeout)) {
				t.Errorf("%s deadline = %v, want %v", args[0], deadline, firstCommand.Add(darwinOpTimeout))
			}
			switch args[0] {
			case "print":
				return "", 113, errors.New("exit status 113")
			case "bootstrap":
				if firstBootstrap.IsZero() {
					firstBootstrap = time.Now()
				}
				if time.Since(firstBootstrap) < 4*time.Second {
					return "", 5, errors.New("exit status 5")
				}
			}
			return "", 0, nil
		}

		installed := make(chan error, 1)
		go func() { installed <- install(e, "darwin", 501) }()
		synctest.Wait()
		time.Sleep(7 * time.Second)
		lock.Unlock()
		if err := <-installed; err != nil {
			t.Fatalf("install after lock contention and staging: %v", err)
		}
		if firstBootstrap.IsZero() || time.Since(firstBootstrap) < 4*time.Second {
			t.Fatal("install did not use the fresh bootstrap retry budget")
		}
	})
}

func TestInstallDarwinRejectsNonTransientBootstrapError(t *testing.T) {
	e, cmds, _ := fakeEnv(t)
	e.sleep = func(time.Duration) { t.Fatal("retried a non-transient bootstrap error") }
	rejected := errors.New("invalid launch daemon plist")
	run := e.run
	e.run = func(name string, args ...string) error {
		err := run(name, args...)
		if args[0] == "bootstrap" {
			return rejected
		}
		return err
	}
	if err := install(e, "darwin", 501); !errors.Is(err, rejected) {
		t.Fatalf("install returned %v, want %v", err, rejected)
	}
	want := []string{"ctl print system/" + Label, "ctl bootout system/" + Label, "ctl print system/" + Label, "ctl bootstrap system " + e.paths.Service}
	if got := *cmds; !reflect.DeepEqual(got, want) {
		t.Fatalf("commands %v, want %v", got, want)
	}
}

func TestInstallDarwinWaitsForLegacyPID(t *testing.T) {
	e, cmds, _ := fakeEnv(t)
	bootedOut := false
	checks := 0
	e.runCtx = func(_ context.Context, name string, args ...string) (string, int, error) {
		*cmds = append(*cmds, name+" "+strings.Join(args, " "))
		switch args[0] {
		case "print":
			if !bootedOut {
				return "system/service = {\n\tpid = 12345\n}\n", 0, nil
			}
			return "", 113, errors.New("exit status 113")
		case "bootout":
			bootedOut = true
		case "bootstrap":
			if checks != 3 {
				t.Fatalf("bootstrap ran after %d PID checks, want 3", checks)
			}
		}
		return "", 0, nil
	}
	e.processAlive = func(pid int) bool {
		if pid != 12345 || !bootedOut {
			t.Fatalf("unexpected PID probe for %d, booted out = %t", pid, bootedOut)
		}
		checks++
		return checks < 3
	}
	e.sleep = func(d time.Duration) { *cmds = append(*cmds, "wait "+d.String()) }
	if err := install(e, "darwin", 501); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ctl print system/" + Label, "ctl bootout system/" + Label, "ctl print system/" + Label,
		"wait 100ms", "wait 100ms", "ctl bootstrap system " + e.paths.Service,
	}
	if !reflect.DeepEqual(*cmds, want) {
		t.Fatalf("commands %v, want %v", *cmds, want)
	}
}

func TestInstallDarwinPersistsLegacyPIDAcrossRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, _ := fakeEnv(t)
		e.darwinTimeout = 350 * time.Millisecond
		path := opLockPath(e.paths.Socket)
		const legacyPID = 12345
		loaded, retry := true, false
		bootstraps, retryProbes := 0, 0
		e.runCtx = func(_ context.Context, _ string, args ...string) (string, int, error) {
			switch args[0] {
			case "print":
				if loaded {
					return "system/service = {\n\tpid = 12345\n}\n", 0, nil
				}
				return "", 113, errors.New("exit status 113")
			case "bootout":
				if info, err := os.Stat(path); err != nil || info.Size() == 0 {
					t.Fatalf("bootout started before the legacy PID was saved: %v", err)
				}
				loaded = false
			case "bootstrap":
				bootstraps++
				if !retry || retryProbes != 3 {
					t.Fatalf("bootstrap ran before the legacy PID exited, retry probes = %d", retryProbes)
				}
			}
			return "", 0, nil
		}
		e.processAlive = func(pid int) bool {
			if pid != legacyPID {
				t.Fatalf("probed PID %d, want %d", pid, legacyPID)
			}
			if !retry {
				return true
			}
			retryProbes++
			return retryProbes < 3
		}
		checkSavedPID := func(want int) {
			t.Helper()
			lock, err := acquireFileLock(path)
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Unlock()
			if pid, err := lock.ReadPID(); err != nil || pid != want {
				t.Fatalf("saved PID = %d, %v, want %d", pid, err, want)
			}
		}
		if err := install(e, "darwin", 501); !errors.Is(err, context.DeadlineExceeded) || loaded || bootstraps != 0 {
			t.Fatalf("first install returned %v, loaded = %t, bootstraps = %d", err, loaded, bootstraps)
		}
		checkSavedPID(legacyPID)
		retry = true
		if err := install(e, "darwin", 501); err != nil || bootstraps != 1 {
			t.Fatalf("retry returned %v, bootstraps = %d", err, bootstraps)
		}
		checkSavedPID(0)
	})
}

func useHelperRemoveDNS(t *testing.T, newDNS func() *sysdns.Manager) {
	t.Helper()
	previous := newHelperRemoveDNS
	t.Cleanup(func() { newHelperRemoveDNS = previous })
	newHelperRemoveDNS = newDNS
}

func TestRemoveDarwinRestoresAndRemovesArmedDNS(t *testing.T) {
	e, cmds, _ := fakeEnv(t)
	for _, path := range []string{e.paths.Binary, e.paths.Owner, e.paths.Service, e.paths.Socket} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("helper"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	armed := seedArmedWiFiDNS(t)
	network := &networkDNSFixture{services: helperNetworkHeader + "Wi-Fi\n", resolvers: map[string]string{"Wi-Fi": sysdns.TUNDNSAddress}}
	e.bootoutPoll = 100 * time.Millisecond
	e.sleep = func(delay time.Duration) { *cmds = append(*cmds, "wait "+delay.String()) }
	run := e.run
	prints := 0
	e.run = func(name string, args ...string) error {
		err := run(name, args...)
		if args[0] == "print" {
			prints++
			if prints <= 2 {
				return nil
			}
		}
		return err
	}
	useHelperRemoveDNS(t, func() *sysdns.Manager {
		if _, err := os.Stat(armed); err != nil {
			t.Fatalf("armed snapshot missing before restore: %v", err)
		}
		want := []string{"ctl print system/" + Label, "ctl bootout system/" + Label, "ctl print system/" + Label, "wait 100ms", "ctl print system/" + Label}
		if got := *cmds; !reflect.DeepEqual(got, want) {
			t.Fatalf("DNS restore ran before the helper unloaded: %v", got)
		}
		return sysdns.New(sysdns.Networksetup{RunContext: network.run}, armed)
	})
	if err := remove(e, "darwin"); err != nil {
		t.Fatal(err)
	}
	if got := network.resolver("Wi-Fi"); got != "8.8.8.8" {
		t.Fatalf("Wi-Fi resolver = %s, want restored DNS", got)
	}
	if _, err := os.Stat(armed); !os.IsNotExist(err) {
		t.Fatalf("armed snapshot remains: %v", err)
	}
	for _, path := range []string{e.paths.Binary, e.paths.Owner, e.paths.Service, e.paths.Socket} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("helper file remains: %s (%v)", path, err)
		}
	}
}

func TestRemoveDarwinRespectsDNSOwnership(t *testing.T) {
	nativeErr := errors.New("native DNS command failed")
	for _, test := range []struct {
		name, wifiDNS string
		cliOwnsDNS    bool
		wifiAbsent    bool
		repairErr     error
	}{
		{name: "CLI owns DNS", wifiDNS: sysdns.TUNDNSAddress, cliOwnsDNS: true},
		{name: "manual DNS", wifiDNS: "9.9.9.9"},
		{name: "Wi-Fi pending", wifiDNS: sysdns.TUNDNSAddress, wifiAbsent: true},
		{name: "native failure", wifiDNS: sysdns.TUNDNSAddress, repairErr: nativeErr},
	} {
		t.Run(test.name, func(t *testing.T) {
			e, _, _ := fakeEnv(t)
			if err := install(e, "darwin", 501); err != nil {
				t.Fatal(err)
			}
			armed := seedArmedWiFiDNS(t)
			original, err := os.ReadFile(armed)
			if err != nil {
				t.Fatal(err)
			}
			services := helperNetworkHeader + "Wi-Fi\n"
			if test.wifiAbsent {
				services = helperNetworkHeader + "Ethernet\n"
			}
			network := &networkDNSFixture{services: services, resolvers: map[string]string{"Wi-Fi": test.wifiDNS, "Ethernet": "1.1.1.1"}}
			commands := 0
			backend := sysdns.Networksetup{RunContext: func(ctx context.Context, name string, args ...string) (string, error) {
				commands++
				if test.repairErr != nil {
					return "", test.repairErr
				}
				return network.run(ctx, name, args...)
			}}
			useHelperRemoveDNS(t, func() *sysdns.Manager { return sysdns.New(backend, armed) })
			if test.cliOwnsDNS {
				release, err := sysdns.New(backend, armed).TryAcquireOwner()
				if err != nil {
					t.Fatal(err)
				}
				defer release()
			}
			if err := remove(e, "darwin"); !errors.Is(err, test.repairErr) {
				t.Fatalf("remove returned %v, want %v", err, test.repairErr)
			}
			if got := network.resolver("Wi-Fi"); got != test.wifiDNS || len(network.written()) != 0 {
				t.Fatalf("uninstall changed Wi-Fi DNS from %s to %s with writes %v", test.wifiDNS, got, network.written())
			}
			data, err := os.ReadFile(armed)
			switch {
			case test.cliOwnsDNS:
				if commands != 0 || err != nil || string(data) != string(original) {
					t.Fatalf("uninstall ran %d DNS commands with a CLI owner, snapshot = %s, %v", commands, data, err)
				}
			case test.wifiAbsent:
				if err != nil || !strings.Contains(string(data), `"pendingRepair":true`) || !strings.Contains(string(data), "8.8.8.8") {
					t.Fatalf("uninstall lost Wi-Fi's pending snapshot: %s, %v", data, err)
				}
			case test.repairErr != nil:
				if err != nil || string(data) != string(original) {
					t.Fatalf("failed repair lost the DNS snapshot: %s, %v", data, err)
				}
			case !errors.Is(err, os.ErrNotExist):
				t.Fatalf("conditional repair retained dns.armed: %v", err)
			}
			for _, path := range []string{e.paths.Binary, e.paths.Service, e.paths.Owner} {
				_, err := os.Stat(path)
				if test.repairErr != nil {
					if err != nil {
						t.Errorf("%s missing after failed DNS repair: %v", path, err)
					}
				} else if !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s remains after uninstall: %v", path, err)
				}
			}
		})
	}
}

func TestRemoveDarwinBootoutTimeoutLeavesDNSAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, cmds, _ := fakeEnv(t)
		e.darwinTimeout = 2 * time.Second
		e.bootoutPoll = time.Second
		e.sleep = func(delay time.Duration) {
			*cmds = append(*cmds, "wait")
			time.Sleep(delay)
		}
		run := e.run
		e.run = func(name string, args ...string) error {
			_ = run(name, args...)
			return nil
		}
		useHelperRemoveDNS(t, func() *sysdns.Manager {
			t.Fatal("DNS restore raced with the still-loaded helper")
			return nil
		})
		if err := remove(e, "darwin"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("remove returned %v, want deadline exceeded while the helper is loaded", err)
		}
		want := []string{
			"ctl print system/" + Label, "ctl bootout system/" + Label,
			"ctl print system/" + Label, "wait",
			"ctl print system/" + Label, "wait",
		}
		if got := *cmds; !reflect.DeepEqual(got, want) {
			t.Fatalf("bootout timeout commands %v, want %v", got, want)
		}
	})
}

func TestRemoveDarwinInconclusiveLaunchctlKeepsFiles(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, _ := fakeEnv(t)
		for _, path := range []string{e.paths.Binary, e.paths.Service} {
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("installed"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		e.darwinTimeout = 350 * time.Millisecond
		ioErr := errors.New("input/output error")
		bootedOut := false
		prints := 0
		e.runCtx = func(_ context.Context, _ string, args ...string) (string, int, error) {
			if args[0] == "bootout" {
				bootedOut = true
			} else if !bootedOut {
				return "", 0, nil
			} else {
				prints++
			}
			return "Input/output error", 5, ioErr
		}
		useHelperRemoveDNS(t, func() *sysdns.Manager {
			t.Fatal("DNS restore ran without confirmed launchd absence")
			return nil
		})
		if err := remove(e, "darwin"); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ioErr) {
			t.Fatalf("remove returned %v, want deadline exceeded with the launchctl error", err)
		}
		if prints < 2 {
			t.Fatalf("ran %d post-bootout prints, want retries", prints)
		}
		for _, path := range []string{e.paths.Binary, e.paths.Service} {
			if got, err := os.ReadFile(path); err != nil || string(got) != "installed" {
				t.Errorf("%s = %q, %v, want the installed file", path, got, err)
			}
		}
	})
}

func TestDarwinInstallAndRemoveAreSerialized(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, _, _ := fakeEnv(t)
		e.runCtx = func(_ context.Context, _ string, args ...string) (string, int, error) {
			if args[0] == "print" {
				return "", 113, errors.New("exit status 113")
			}
			return "", 0, nil
		}
		if err := install(e, "darwin", 501); err != nil {
			t.Fatal(err)
		}

		armed := seedArmedWiFiDNS(t)
		network := &networkDNSFixture{services: helperNetworkHeader + "Wi-Fi\n", resolvers: map[string]string{"Wi-Fi": sysdns.TUNDNSAddress}}
		entered, release := make(chan struct{}), make(chan struct{})
		resume := sync.OnceFunc(func() { close(release) })
		defer resume()
		network.beforeRead = func(ctx context.Context) error {
			close(entered)
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		useHelperRemoveDNS(t, func() *sysdns.Manager {
			return sysdns.New(sysdns.Networksetup{RunContext: network.run}, armed)
		})
		removed := make(chan error, 1)
		go func() { removed <- remove(e, "darwin") }()
		awaitHelperResult(t, entered, "remove to reach DNS restore")

		staging := make(chan struct{})
		upgrade := e
		upgrade.exe = func() (string, error) {
			close(staging)
			return e.exe()
		}
		installed := make(chan error, 1)
		go func() { installed <- install(upgrade, "darwin", 502) }()
		synctest.Wait()
		select {
		case <-staging:
			t.Error("install began staging while remove was restoring DNS")
		default:
		}
		resume()
		if err := awaitHelperResult(t, removed, "remove to finish"); err != nil {
			t.Error(err)
		}
		if err := awaitHelperResult(t, installed, "install to finish"); err != nil {
			t.Error(err)
		}
		for path, want := range map[string]string{
			e.paths.Binary: "binary", e.paths.Owner: "502\n", e.paths.Service: RenderPlist(e.paths.Binary),
		} {
			if got, err := os.ReadFile(path); err != nil || string(got) != want {
				t.Errorf("%s = %q, %v, want %q", path, got, err, want)
			}
		}
	})
}

func TestHelperFileLockKeepsInodeAndHonorsDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "run", "helper.lock")
		lock, err := acquireFileLock(path)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Unlock()
		before, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		if contender, err := acquireFileLockCtx(ctx, path); !errors.Is(err, context.DeadlineExceeded) {
			contender.Unlock()
			t.Fatalf("contended lock returned %v, want deadline exceeded", err)
		}
		lock.Unlock()
		reacquired, err := acquireFileLock(path)
		if err != nil {
			t.Fatal(err)
		}
		reacquired.Unlock()
		after, err := os.Stat(path)
		if err != nil || !os.SameFile(before, after) || after.Mode().Perm() != 0600 {
			t.Fatalf("lock inode or mode changed after reacquiring: %v, %v", after, err)
		}
	})
}

func TestInstallRefusesBadUID(t *testing.T) {
	for _, uid := range []int{0, -1, 999999999} {
		if err := checkUID(uid); err == nil {
			t.Errorf("uid %d accepted", uid)
		}
	}
}
