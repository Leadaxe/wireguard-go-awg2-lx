/* SPDX-License-Identifier: MIT
 *
 * lx: sing-box-lx SPEC 101 — the masquerade burst and its initiation reach the
 * bind one datagram per send, so StdNetBind has nothing to coalesce into a UDP
 * GSO message with a junk-sized segment.
 */

package device

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/sagernet/wireguard-go/conn"
)

// sendCountBind records how many datagrams each Send was handed.
type sendCountBind struct {
	*chanBind
	mu    sync.Mutex
	sends [][]int
	// maxDatagram, when set, fails a longer datagram as a socket does with EMSGSIZE.
	maxDatagram int
}

var errTestMessageTooLong = errors.New("message too long")

func (b *sendCountBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	sizes := make([]int, len(bufs))
	for i, buf := range bufs {
		sizes[i] = len(buf) - offset
	}
	b.mu.Lock()
	b.sends = append(b.sends, sizes)
	b.mu.Unlock()
	for _, size := range sizes {
		if b.maxDatagram > 0 && size > b.maxDatagram {
			return errTestMessageTooLong
		}
	}
	return b.chanBind.Send(bufs, ep, offset)
}

// newBurstPeer brings up a device with one peer over a sendCountBind.
func newBurstPeer(t *testing.T, params string) (*sendCountBind, *Peer) {
	t.Helper()
	skA, err := newPrivateKey()
	if err != nil {
		t.Fatalf("newPrivateKey A: %v", err)
	}
	skB, err := newPrivateKey()
	if err != nil {
		t.Fatalf("newPrivateKey B: %v", err)
	}
	pkB := skB.publicKey()

	inner, _ := newChanBindPair()
	bind := &sendCountBind{chanBind: inner}
	dev := NewDevice(context.Background(), newChanTun(), bind, NewLogger(LogLevelError, "dev: "), 1)
	t.Cleanup(dev.Close)

	cfg := fmt.Sprintf(
		"private_key=%s\n%sreplace_peers=true\npublic_key=%s\nendpoint=127.0.0.1:2\nallowed_ip=%s/32\n",
		hex.EncodeToString(skA[:]), params, hex.EncodeToString(pkB[:]), testIPB)
	if err := dev.IpcSet(cfg); err != nil {
		t.Fatalf("IpcSet: %v", err)
	}
	if err := dev.Up(); err != nil {
		t.Fatalf("Up: %v", err)
	}
	peer := dev.LookupPeer(pkB)
	if peer == nil {
		t.Fatal("peer not found")
	}
	return bind, peer
}

func TestLXHandshakeBurstOneDatagramPerSend(t *testing.T) {
	// Proton's junk: three datagrams of 1-3 bytes, the sizes the kernel would
	// otherwise be asked to segment by.
	bind, peer := newBurstPeer(t, fmt.Sprintf("jc=3\njmin=1\njmax=3\ni1=<b 0x%s>\n", hex.EncodeToString(burstTestI1)))
	if err := peer.SendHandshakeInitiation(false); err != nil {
		t.Fatalf("SendHandshakeInitiation: %v", err)
	}

	bind.mu.Lock()
	defer bind.mu.Unlock()
	// i1, three junk datagrams, the initiation
	if len(bind.sends) != 5 {
		t.Fatalf("bind saw %d sends, want 5: %v", len(bind.sends), bind.sends)
	}
	for i, sizes := range bind.sends {
		if len(sizes) != 1 {
			t.Fatalf("send %d carried %d datagrams, want 1: %v", i, len(sizes), bind.sends)
		}
	}
	if got := bind.sends[0][0]; got != len(burstTestI1) {
		t.Fatalf("first datagram is %d bytes, want the %d-byte i1", got, len(burstTestI1))
	}
	for i := 1; i <= 3; i++ {
		if got := bind.sends[i][0]; got < 1 || got > 3 {
			t.Fatalf("datagram %d is %d bytes, want 1-3 byte junk", i, got)
		}
	}
	if got := bind.sends[4][0]; got != MessageInitiationSize {
		t.Fatalf("last datagram is %d bytes, want the %d-byte initiation", got, MessageInitiationSize)
	}
}

// A burst datagram the socket refuses ends the burst: the initiation does not
// go out without the masquerade in front of it, and the error is reported.
func TestLXHandshakeBurstStopsAtFailedDatagram(t *testing.T) {
	bind, peer := newBurstPeer(t, "jc=3\njmin=600\njmax=600\n")
	bind.maxDatagram = 500
	if err := peer.SendHandshakeInitiation(false); !errors.Is(err, errTestMessageTooLong) {
		t.Fatalf("SendHandshakeInitiation error = %v, want %v", err, errTestMessageTooLong)
	}

	bind.mu.Lock()
	defer bind.mu.Unlock()
	if len(bind.sends) != 1 || bind.sends[0][0] != 600 {
		t.Fatalf("bind saw %v, want the first junk datagram only", bind.sends)
	}
}
