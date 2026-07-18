package tunwg

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ScoreScrape/tunwg/internal"
	"github.com/armon/go-proxyproto"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type Listener struct {
	inner net.Listener
	port  uint16
}

var _ net.Listener = (*Listener)(nil)

func (l *Listener) Accept() (net.Conn, error) {
	return l.inner.Accept()
}

func (l *Listener) Close() error {
	return l.inner.Close()
}

func (l *Listener) Addr() net.Addr {
	return l
}

func (l *Listener) Network() string {
	return "tunwg"
}

func (l *Listener) String() string {
	return internal.GetEncodedIPPort(netip.AddrPortFrom(internal.GetLocalWgIp(), l.port))
}

// A hung request without a timeout would stall backgroundMonitor forever.
var apiHTTPClient = &http.Client{Timeout: 15 * time.Second}

// Bumped on stale handshakes to rotate to the next resolved server address.
var endpointAttempt atomic.Uint32

func addServerPeer() error {
	slog.Info("initiating handshake to server")
	key := internal.GetPublicKey()
	req := internal.AddPeerReq{
		Key: key[:],
	}
	reqBytes, err := json.Marshal(req)
	if err != nil {
		return err
	}
	httpReq, err := http.NewRequest("POST", "https://"+internal.ApiDomain()+"/add", bytes.NewReader(reqBytes))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if authKey := internal.AuthKey(); authKey != "" {
		httpReq.Header.Set("X-Authorization", authKey)
	}
	httpResp, err := apiHTTPClient.Do(httpReq)
	if err != nil {
		return err
	}
	defer httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK {
		return fmt.Errorf("error adding peer: %v", httpResp.Status)
	}
	respBytes, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return err
	}
	resp := internal.AddPeerResp{}
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return err
	}
	servKey, err := wgtypes.NewKey(resp.Key)
	if err != nil {
		return err
	}
	endpoint := resp.Endpoint
	if internal.UseRelay() {
		ep, err := establishRelay()
		if err != nil {
			return err
		}
		endpoint = ep
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	endpoint, err = internal.ResolveEndpoint(ctx, endpoint, endpointAttempt.Load())
	if err != nil {
		return err
	}
	slog.Info("using server endpoint", "endpoint", endpoint)
	return internal.WgSetIpc([]string{
		"replace_peers=true",
		"public_key=" + hex.EncodeToString(servKey[:]),
		"endpoint=" + endpoint,
		fmt.Sprintf("allowed_ip=%v/128", internal.GetIPForKey(servKey)),
		"persistent_keepalive_interval=25",
	})
}

func NewListener(name string) (net.Listener, error) {
	if err := internal.Initialize(); err != nil {
		return nil, err
	}
	h256 := sha256.Sum256([]byte(name))
	port := binary.LittleEndian.Uint16(h256[:2])

	l, err := internal.ListenTCPWg(&net.TCPAddr{Port: int(port)})
	if err != nil {
		return nil, err
	}
	if err := startListeners(); err != nil {
		l.Close()
		return nil, err
	}
	pl := &proxyproto.Listener{Listener: l, UnknownOK: true}
	tl := tls.NewListener(&Listener{pl, port}, internal.GetTLSConfig())
	slog.Info("listener started", "target", name, "url", fmt.Sprintf("https://%v.%v", tl.Addr(), internal.ApiDomain()))
	return tl, nil
}

var (
	handshakeMu   sync.Mutex
	handshakeDone bool
)

// Not a sync.Once: a failed first handshake needs to stay retryable.
func startListeners() error {
	handshakeMu.Lock()
	defer handshakeMu.Unlock()
	if handshakeDone {
		return nil
	}
	if err := internal.Initialize(); err != nil {
		return err
	}
	if err := addServerPeer(); err != nil {
		return err
	}
	handshakeDone = true
	go backgroundMonitor()
	return nil
}

// How long to wait for a wireguard handshake before trying the next server
// address. Real handshakes land well under a second; a silent endpoint
// (firewalled UDP, broken v6 path) produces nothing at all.
const handshakeConfirmWindow = 10 * time.Second

// Cap on consecutive rotations per outage so a fully unreachable server
// falls back to the monitor cadence instead of spinning.
const maxEndpointRotations = 4

func backgroundMonitor() {
	// The address preference can be wrong in ways ResolveEndpoint can't see,
	// e.g. the server's firewall dropping UDP on v6 only. Confirm the first
	// handshake quickly instead of leaving the tunnel dark until the first
	// monitor tick.
	confirmHandshake()

	for range time.Tick(30 * time.Second) {
		dev, err := internal.GetWgDeviceInfo()
		if err != nil {
			slog.Warn("failed to get wireguard device info", "err", err)
			continue
		}
		if len(dev.Peers) != 1 {
			slog.Warn("unexpected wireguard peer count", "peers", len(dev.Peers))
			continue
		}
		p := dev.Peers[0]
		if time.Since(p.LastHandshakeTime) > 150*time.Second {
			// The current address may resolve fine but drop traffic (broken v6 etc).
			endpointAttempt.Add(1)
			if err := addServerPeer(); err != nil {
				slog.Warn("lost connection to server", "err", err)
				continue
			}
			confirmHandshake()
		} else {
			endpointAttempt.Store(0)
		}
	}
}

// confirmHandshake waits for the current peer to complete a handshake,
// rotating through the server's other addresses until one passes traffic.
func confirmHandshake() {
	for i := 0; i < maxEndpointRotations; i++ {
		if waitForHandshake(handshakeConfirmWindow) {
			return
		}
		endpointAttempt.Add(1)
		slog.Warn("no wireguard handshake with server, rotating endpoint")
		if err := addServerPeer(); err != nil {
			slog.Warn("lost connection to server", "err", err)
			return
		}
	}
	slog.Warn("no wireguard handshake on any server address, leaving retries to the monitor")
}

// waitForHandshake polls the device until the peer reports a completed
// handshake. Peers reset to a zero handshake time when (re)added, so a
// recent timestamp means the current endpoint passes traffic.
func waitForHandshake(window time.Duration) bool {
	deadline := time.Now().Add(window)
	for time.Now().Before(deadline) {
		time.Sleep(time.Second)
		dev, err := internal.GetWgDeviceInfo()
		if err != nil || len(dev.Peers) != 1 {
			continue
		}
		hs := dev.Peers[0].LastHandshakeTime
		if !hs.IsZero() && time.Since(hs) < 150*time.Second {
			return true
		}
	}
	return false
}

func establishRelay() (string, error) {
	server := internal.ApiDomain()
	if internal.TestOnlyRunLocalhost() {
		server = "127.0.0.1"
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", fmt.Sprintf("%s:443", server), &tls.Config{
		ServerName:         internal.ApiDomain(),
		InsecureSkipVerify: internal.TestOnlyRunLocalhost(),
	})
	if err != nil {
		return "", err
	}
	httpReq, err := http.NewRequest("GET", "https://"+internal.ApiDomain()+"/relay", nil)
	if err != nil {
		conn.Close()
		return "", err
	}
	httpReq.Header.Set("Connection", "Upgrade")
	httpReq.Header.Set("Upgrade", "udp-relay")
	if authKey := internal.AuthKey(); authKey != "" {
		httpReq.Header.Set("X-Authorization", authKey)
	}

	// Only for the upgrade exchange, cleared again before relaying.
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := httpReq.Write(conn); err != nil {
		conn.Close()
		return "", err
	}
	httpResp, err := http.ReadResponse(bufio.NewReader(conn), httpReq)
	if err != nil {
		conn.Close()
		return "", err
	}
	if httpResp.StatusCode != http.StatusSwitchingProtocols {
		b, _ := io.ReadAll(httpResp.Body)
		httpResp.Body.Close()
		conn.Close()
		return "", fmt.Errorf("unexpected relay status: %v %v", httpResp.StatusCode, string(b))
	}
	conn.SetDeadline(time.Time{})
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		conn.Close()
		return "", err
	}
	dev, err := internal.GetWgDeviceInfo()
	if err != nil {
		conn.Close()
		udpConn.Close()
		return "", err
	}
	go func() {
		err := internal.RelayServer(conn, udpConn, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: dev.ListenPort})
		if err != nil && !errors.Is(err, io.EOF) {
			slog.Error("client relay error", "err", err)
		}
	}()
	return udpConn.LocalAddr().String(), nil
}
