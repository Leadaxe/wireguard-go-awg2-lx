/* SPDX-License-Identifier: MIT
 *
 * lx: sing-box-lx SPEC 195 — WARP's 16-byte refusal of a roamed session
 * starts a handshake at once; the current keypair is kept.
 */

package device

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/wireguard-go/conn"
)

// Real pairs captured on a live WARP (2026-12-20/21): the first 16 bytes of
// our transport packet and the refusal that answered it.
var warpRefusalVectors = []struct {
	ours, refusal string
}{
	{"04788995" + "0149f900" + "0400000000000000", "cf000000" + "0049f901" + "0400000000000000"},
	{"0459baaf" + "05c5fe00" + "0100000000000000", "cf000000" + "00c5fe05" + "0100000000000000"},
	{"0459baaf" + "00c5fe00" + "0400000000000000", "cf000000" + "00c5fe00" + "0400000000000000"},
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestWarpRefusalMatches(t *testing.T) {
	for _, v := range warpRefusalVectors {
		ours := mustHex(t, v.ours)
		refusal := mustHex(t, v.refusal)
		index := binary.LittleEndian.Uint32(ours[4:8])
		counter := binary.LittleEndian.Uint64(ours[8:16])
		if !warpRefusalMatches(refusal, index, counter) {
			t.Errorf("%s -> %s: not taken with exactly the sent count", v.ours, v.refusal)
		}
		if !warpRefusalMatches(refusal, index, counter+100) {
			t.Errorf("%s -> %s: not taken with more packets sent", v.ours, v.refusal)
		}
		if warpRefusalMatches(refusal, index, counter-1) {
			t.Errorf("%s -> %s: taken with a counter above the sent count", v.ours, v.refusal)
		}
	}

	ours := mustHex(t, warpRefusalVectors[0].ours)
	index := binary.LittleEndian.Uint32(ours[4:8]) // wire 01 49 f9 00
	base := mustHex(t, warpRefusalVectors[0].refusal)
	variant := func(edit func(p []byte)) []byte {
		p := append([]byte(nil), base...)
		edit(p)
		return p
	}
	cases := []struct {
		name   string
		packet []byte
		want   bool
	}{
		{"byte 4 not zero", variant(func(p []byte) { p[4] = 0x7a }), true},
		{"our index unchanged", variant(func(p []byte) { copy(p[4:8], ours[4:8]) }), true},
		{"bytes 1-3 not zero", variant(func(p []byte) { p[1], p[2], p[3] = 1, 2, 3 }), true},
		{"other first byte", variant(func(p []byte) { p[0] = 0xce }), false},
		{"transport type", variant(func(p []byte) { p[0] = byte(MessageTransportType) }), false},
		{"byte 5 differs", variant(func(p []byte) { p[5] ^= 1 }), false},
		{"byte 6 differs", variant(func(p []byte) { p[6] ^= 1 }), false},
		{"byte 7 differs", variant(func(p []byte) { p[7] ^= 1 }), false},
		{"our index with byte 7 changed", variant(func(p []byte) { copy(p[4:8], ours[4:8]); p[7] = 0x55 }), false},
		{"15 bytes", base[:15], false},
		{"17 bytes", append(append([]byte(nil), base...), 0), false},
	}
	for _, c := range cases {
		if got := warpRefusalMatches(c.packet, index, 4); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// refusalBind is a chanBind whose receive side also delivers datagrams
// injected by the test from any source endpoint, and whose send side records
// handshake initiations and can swallow every send.
type refusalBind struct {
	*chanBind
	inject chan refusalDatagram // unbuffered: a send returns once the receive loop took it

	mu          sync.Mutex
	initiations int
	drop        bool
}

type refusalDatagram struct {
	packet []byte
	from   conn.Endpoint
}

func (b *refusalBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.chanBind.mu.Lock()
	b.chanBind.closeSignal = make(chan struct{})
	closeSignal := b.chanBind.closeSignal
	b.chanBind.mu.Unlock()
	fn := func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		select {
		case <-closeSignal:
			return 0, net.ErrClosed
		case pkt := <-b.rx:
			packets[0] = conn.ReceivedPacket{Size: copy(slab, pkt), Endpoint: b.target}
			return 1, nil
		case d := <-b.inject:
			packets[0] = conn.ReceivedPacket{Size: copy(slab, d.packet), Endpoint: d.from}
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{fn}, uint16(b.source), nil
}

func (b *refusalBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	b.mu.Lock()
	for _, buf := range bufs {
		pkt := buf[offset:]
		if len(pkt) == MessageInitiationSize && binary.LittleEndian.Uint32(pkt) == MessageInitiationType {
			b.initiations++
		}
	}
	drop := b.drop
	b.mu.Unlock()
	if drop {
		return nil
	}
	return b.chanBind.Send(bufs, ep, offset)
}

func (b *refusalBind) initiationCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.initiations
}

func (b *refusalBind) setDrop(drop bool) {
	b.mu.Lock()
	b.drop = drop
	b.mu.Unlock()
}

type logCapture struct {
	mu    sync.Mutex
	lines []string
}

func (l *logCapture) logger() *Logger {
	return &Logger{
		Verbosef: func(format string, args ...any) {
			l.mu.Lock()
			l.lines = append(l.lines, fmt.Sprintf(format, args...))
			l.mu.Unlock()
		},
		Errorf: DiscardLogf,
	}
}

func (l *logCapture) count(substr string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, line := range l.lines {
		if strings.Contains(line, substr) {
			n++
		}
	}
	return n
}

type refusalPair struct {
	devA  *Device
	bindA *refusalBind
	tunA  *chanTun
	tunB  *chanTun
	peer  *Peer // devA's peer (B)
	log   *logCapture
	kp    *Keypair // devA's current keypair once the session is up
}

// newRefusalPair brings up A (client, the side under test) and B (server)
// and completes a session initiated by A.
func newRefusalPair(t *testing.T) *refusalPair {
	t.Helper()

	skA, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	skB, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pkA, pkB := skA.publicKey(), skB.publicKey()

	rawA, rawB := newChanBindPair()
	bindA := &refusalBind{chanBind: rawA, inject: make(chan refusalDatagram)}
	tunA, tunB := newChanTun(), newChanTun()
	logA := &logCapture{}

	devA := NewDevice(context.Background(), tunA, bindA, logA.logger(), 1)
	devB := NewDevice(context.Background(), tunB, rawB, NewLogger(LogLevelError, "devB: "), 1)
	t.Cleanup(devA.Close)
	t.Cleanup(devB.Close)

	cfgA := fmt.Sprintf("private_key=%s\nreplace_peers=true\npublic_key=%s\nendpoint=127.0.0.1:2\nallowed_ip=%s/32\n",
		hex.EncodeToString(skA[:]), hex.EncodeToString(pkB[:]), testIPB)
	cfgB := fmt.Sprintf("private_key=%s\nreplace_peers=true\npublic_key=%s\nendpoint=127.0.0.1:1\nallowed_ip=%s/32\n",
		hex.EncodeToString(skB[:]), hex.EncodeToString(pkA[:]), testIPA)
	if err := devA.IpcSet(cfgA); err != nil {
		t.Fatal(err)
	}
	if err := devB.IpcSet(cfgB); err != nil {
		t.Fatal(err)
	}
	if err := devA.Up(); err != nil {
		t.Fatal(err)
	}
	if err := devB.Up(); err != nil {
		t.Fatal(err)
	}

	pkt := buildIPv4Packet(testIPA, testIPB, 8)
	awaitPacket(t, tunB, pkt, func() { tunA.toDevice <- pkt })

	devA.peers.RLock()
	peer := devA.peers.keyMap[pkB]
	devA.peers.RUnlock()

	pair := &refusalPair{devA: devA, bindA: bindA, tunA: tunA, tunB: tunB, peer: peer, log: logA}
	pair.kp = peer.keypairs.Current()
	if pair.kp == nil {
		t.Fatal("no current keypair after the first handshake")
	}
	return pair
}

// injectFrom hands a datagram to A's receive loop and returns once the loop
// has processed it (the next, 1-byte datagram is taken only after that) and the
// handshake it may have started is sent.
func (p *refusalPair) injectFrom(from conn.Endpoint, packet []byte) {
	p.bindA.inject <- refusalDatagram{packet: packet, from: from}
	p.bindA.inject <- refusalDatagram{packet: []byte{0}, from: from}
	for p.peer.warpRefusalSending.Load() {
		time.Sleep(time.Millisecond)
	}
}

func (p *refusalPair) inject(packet []byte) { p.injectFrom(chanEndpoint(2), packet) }

// refusal builds WARP's refusal of A's current session the way WARP does:
// byte 4 of our index moved to byte 7, byte 4 set to b4.
func (p *refusalPair) refusal(b4 byte, counter uint64) []byte {
	var ours [4]byte
	binary.LittleEndian.PutUint32(ours[:], p.kp.remoteIndex)
	r := make([]byte, warpRefusalSize)
	r[0] = warpRefusalType
	r[4], r[5], r[6], r[7] = b4, ours[1], ours[2], ours[0]
	binary.LittleEndian.PutUint64(r[8:], counter)
	return r
}

// allowHandshake moves the last initiation back past the rekey timeout, as if
// it had passed, so the next initiation is not rate-limited.
func (p *refusalPair) allowHandshake() {
	p.peer.handshake.mutex.Lock()
	p.peer.handshake.lastSentHandshake = time.Now().Add(-2 * RekeyTimeout)
	p.peer.handshake.mutex.Unlock()
}

func (p *refusalPair) sessionHex() string {
	var ours [4]byte
	binary.LittleEndian.PutUint32(ours[:], p.kp.remoteIndex)
	return hex.EncodeToString(ours[:])
}

// TestWarpRefusalStartsHandshake: acceptance 1, 2 and 4 — a refusal of the
// current session starts a handshake and keeps the keypair until the new one
// arrives; near misses start nothing.
func TestWarpRefusalStartsHandshake(t *testing.T) {
	p := newRefusalPair(t)
	p.bindA.setDrop(true) // the initiation goes nowhere: the old keypair must stay
	p.allowHandshake()
	sent := p.kp.sendNonce.Load()
	if sent == 0 {
		t.Fatal("no packets sent in the session")
	}
	base := p.bindA.initiationCount()

	good := p.refusal(0, sent-1)
	nearMisses := []struct {
		name   string
		from   conn.Endpoint
		packet []byte
	}{
		{"other first byte", chanEndpoint(2), func() []byte { r := append([]byte(nil), good...); r[0] = 0xce; return r }()},
		{"other address", chanEndpoint(3), good},
		{"other session", chanEndpoint(2), func() []byte { r := append([]byte(nil), good...); r[5] ^= 0xff; return r }()},
		{"counter above sent", chanEndpoint(2), p.refusal(0, sent+1)},
		{"17 bytes", chanEndpoint(2), append(append([]byte(nil), good...), 0)},
	}
	for _, m := range nearMisses {
		p.injectFrom(m.from, m.packet)
		if got := p.bindA.initiationCount(); got != base {
			t.Fatalf("%s: %d initiations sent, want none", m.name, got-base)
		}
	}

	// Byte 4 not zero, the rest matching: taken.
	p.inject(p.refusal(0x7a, sent-1))
	if got := p.bindA.initiationCount(); got != base+1 {
		t.Fatalf("refusal: %d initiations sent, want 1", got-base)
	}
	if cur := p.peer.keypairs.Current(); cur != p.kp {
		t.Fatal("the refusal replaced or dropped the current keypair")
	}
	if n := p.kp.sendNonce.Load(); n >= RejectAfterMessages {
		t.Fatal("the refusal expired the current keypair")
	}

	// The handshake goes through: the new keypair takes over. B takes the
	// retry only past its initiation flood limit.
	time.Sleep(2 * HandshakeInitationRate)
	p.bindA.setDrop(false)
	p.allowHandshake()
	expiredRetransmitHandshake(p.peer)
	for deadline := time.Now().Add(5 * time.Second); p.peer.keypairs.Current() == p.kp; {
		if time.Now().After(deadline) {
			t.Fatal("no new keypair after the handshake")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// A refusal that repeats our index unchanged: taken.
	p.kp = p.peer.keypairs.Current()
	p.bindA.setDrop(true)
	p.peer.timers.retransmitHandshake.Del()
	p.allowHandshake()
	base = p.bindA.initiationCount()
	same := p.refusal(0, 0)
	binary.LittleEndian.PutUint32(same[4:8], p.kp.remoteIndex)
	p.inject(same)
	if got := p.bindA.initiationCount(); got != base+1 {
		t.Fatalf("unchanged index: %d initiations sent, want 1", got-base)
	}
}

// TestWarpRefusalStreamRateLimited: acceptance 3 — a stream of refusals starts
// one handshake per rekey timeout.
func TestWarpRefusalStreamRateLimited(t *testing.T) {
	p := newRefusalPair(t)
	p.bindA.setDrop(true)
	p.allowHandshake()
	base := p.bindA.initiationCount()

	r := p.refusal(0, 0)
	for range 50 {
		p.inject(r)
	}
	if got := p.bindA.initiationCount(); got != base+1 {
		t.Fatalf("50 refusals: %d initiations sent, want 1", got-base)
	}

	// Within the rekey timeout and with no cycle pending: still rate-limited.
	p.peer.timers.retransmitHandshake.Del()
	for range 50 {
		p.inject(r)
	}
	if got := p.bindA.initiationCount(); got != base+1 {
		t.Fatalf("refusals within the rekey timeout: %d initiations sent, want 1", got-base)
	}

	// The rekey timeout has passed: the next refusal starts the next one.
	p.allowHandshake()
	p.inject(r)
	if got := p.bindA.initiationCount(); got != base+2 {
		t.Fatalf("after the rekey timeout: %d initiations sent, want 2", got-base)
	}
}

// TestWarpRefusalLog: acceptance 5 — the line of a refusal taken carries both
// byte strings, one per handshake started; the line of a datagram not taken
// carries both too and is limited to one per 5 s per peer.
func TestWarpRefusalLog(t *testing.T) {
	p := newRefusalPair(t)
	p.bindA.setDrop(true)
	p.allowHandshake()
	session := p.sessionHex()

	r := p.refusal(0x7a, 0)
	p.inject(r)
	p.inject(r) // rate-limited: no second line
	taken := fmt.Sprintf("WARP refused session %s (refusal %s), handshake started", session, hex.EncodeToString(r))
	if n := p.log.count(taken); n != 1 {
		t.Fatalf("taken line %q seen %d times, want 1", taken, n)
	}
	if n := p.log.count("WARP refused session"); n != 1 {
		t.Fatalf("%d taken lines for one handshake, want 1", n)
	}

	bad := p.refusal(0, 0)
	bad[6] ^= 0xff
	ignored := fmt.Sprintf("Ignoring 16-byte datagram %s: not a refusal of session %s", hex.EncodeToString(bad), session)
	p.inject(bad)
	p.inject(bad)
	if n := p.log.count(ignored); n != 1 {
		t.Fatalf("ignored line %q seen %d times, want 1", ignored, n)
	}

	// 5 seconds later the next one is logged again.
	p.peer.warpRefusalLogged.Add(-int64(warpRefusalLogInterval))
	p.inject(bad)
	if n := p.log.count(ignored); n != 2 {
		t.Fatalf("ignored line seen %d times after the interval, want 2", n)
	}

	// Other address: no peer, no line.
	p.peer.warpRefusalLogged.Store(0)
	p.injectFrom(chanEndpoint(3), bad)
	if n := p.log.count("Ignoring 16-byte datagram"); n != 2 {
		t.Fatalf("a datagram from another address was logged")
	}

	// Another first byte from the peer's address: not taken, but logged, so
	// that a change of the marker on the server side is visible.
	other := p.refusal(0, 0)
	other[0] = 0xce
	p.inject(other)
	if n := p.log.count("Ignoring 16-byte datagram " + hex.EncodeToString(other)); n != 1 {
		t.Fatalf("a 16-byte datagram with another first byte was logged %d times, want 1", n)
	}
}

// TestWarpRefusalDuringBindUpdate: the initiation a refusal starts is held in
// the endpoint resolver (a peer with a domain address, slow DNS after a network
// change) while the socket is reopened. The reopening waits for the receive
// loop under the net lock and the send path needs that lock, so an initiation
// sent from the receive loop itself hangs both for good.
func TestWarpRefusalDuringBindUpdate(t *testing.T) {
	p := newRefusalPair(t)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	p.devA.SetEndpointResolverFunc(func(NoisePublicKey) ([]conn.Endpoint, error) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return nil, nil
	})
	p.allowHandshake()
	base := p.bindA.initiationCount()
	p.bindA.inject <- refusalDatagram{packet: p.refusal(0, 0), from: chanEndpoint(2)}
	<-entered

	updated := make(chan error, 1)
	go func() { updated <- p.devA.BindUpdate() }()
	time.Sleep(100 * time.Millisecond) // BindUpdate holds the net lock, or is done
	close(release)
	select {
	case err := <-updated:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		// The device is locked for good and Close would hang as well.
		panic("BindUpdate hangs: the refusal's initiation is sent from the receive loop")
	}
	for deadline := time.Now().Add(5 * time.Second); p.bindA.initiationCount() == base; {
		if time.Now().After(deadline) {
			t.Fatal("the refusal started no handshake")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestWarpRefusalRacesBindUpdate: refusals keep arriving while the socket is
// reopened over and over; every reopening returns.
func TestWarpRefusalRacesBindUpdate(t *testing.T) {
	p := newRefusalPair(t)
	p.bindA.setDrop(true)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			p.peer.timers.retransmitHandshake.Del()
			p.allowHandshake()
			select {
			case p.bindA.inject <- refusalDatagram{packet: p.refusal(0, 0), from: chanEndpoint(2)}:
			case <-stop:
				return
			}
		}
	}()
	done := make(chan error, 1)
	go func() {
		for range 300 {
			if err := p.devA.BindUpdate(); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		panic("BindUpdate hangs under a stream of refusals")
	}
	close(stop)
	wg.Wait()
}
