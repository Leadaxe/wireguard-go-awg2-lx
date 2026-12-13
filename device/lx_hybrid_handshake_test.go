/* SPDX-License-Identifier: MIT
 *
 * lx hybrid-handshake — post-quantum hybrid handshakes on plain WireGuard.
 *
 * Tailscale (capability version 152 and newer) turns on hybrid handshakes
 * between peers that both support them: the initiation grows to
 * MessageHybridInitiationSize, the response to MessageHybridResponseSize, and
 * a retry sets handshakeRetryMask in the type word. The AmneziaWG
 * classification matched handshakes by the classic sizes only, dropped every
 * hybrid message as "unknown type", and two such peers never got a session
 * (sing-box-lx 1.15: Taildrop and every other tailnet connection timed out).
 */

package device

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"testing"
)

func newClassifyDevice(t *testing.T, obfuscation string) *Device {
	t.Helper()
	sk, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	bindA, _ := newChanBindPair()
	dev := NewDevice(context.Background(), newChanTun(), bindA, NewLogger(LogLevelError, "dev: "), 1)
	t.Cleanup(dev.Close)
	if err := dev.IpcSet("private_key=" + hex.EncodeToString(sk[:]) + "\n" + obfuscation); err != nil {
		t.Fatalf("IpcSet: %v", err)
	}
	return dev
}

func typedMessage(size int, messageType uint32, retry bool) []byte {
	packet := make([]byte, size)
	putTypeField(packet, messageType, retry)
	for i := 4; i < size; i++ {
		packet[i] = byte(i)
	}
	return packet
}

func TestHybridHandshakeClassifiedOnPlainWireGuard(t *testing.T) {
	dev := newClassifyDevice(t, "")
	zeroHash := make([]byte, 8)
	cases := []struct {
		name     string
		size     int
		typ      uint32
		retry    bool
		wantSize int
		wantType uint32
	}{
		{"hybrid initiation", MessageHybridInitiationSize, MessageInitiationType, false, MessageHybridInitiationSize, MessageInitiationType},
		{"hybrid initiation retry", MessageHybridInitiationSize, MessageInitiationType, true, MessageHybridInitiationSize, MessageInitiationType},
		{"hybrid response", MessageHybridResponseSize, MessageResponseType, false, MessageHybridResponseSize, MessageResponseType},
		{"hybrid response retry", MessageHybridResponseSize, MessageResponseType, true, MessageHybridResponseSize, MessageResponseType},
		{"classic initiation", MessageInitiationSize, MessageInitiationType, false, MessageInitiationSize, MessageInitiationType},
		{"classic response", MessageResponseSize, MessageResponseType, false, MessageResponseSize, MessageResponseType},
		{"hybrid initiation size, response type", MessageHybridInitiationSize, MessageResponseType, false, 0, MessageUnknownType},
		{"hybrid response size, initiation type", MessageHybridResponseSize, MessageInitiationType, false, 0, MessageUnknownType},
		{"hybrid initiation size, cookie type", MessageHybridInitiationSize, MessageCookieReplyType, false, 0, MessageUnknownType},
	}
	for _, c := range cases {
		size, typ, padding := dev.DeterminePacketTypeAndPadding(typedMessage(c.size, c.typ, c.retry), zeroHash)
		if size != c.wantSize || typ != c.wantType || padding != 0 {
			t.Errorf("%s: got size %d type %d padding %d, want size %d type %d padding 0", c.name, size, typ, padding, c.wantSize, c.wantType)
		}
	}
}

// Any AmneziaWG parameter keeps the reference order: a hybrid-sized message is
// not recognized as a hybrid handshake there.
func TestHybridHandshakeNotClaimedUnderAmneziaWG(t *testing.T) {
	zeroHash := make([]byte, 8)
	cases := []struct {
		name        string
		obfuscation string
		packet      []byte
		hash        []byte
	}{
		{"init padding", "s1=16\n", typedMessage(MessageHybridInitiationSize, MessageInitiationType, false), zeroHash},
		{"response padding", "s2=16\n", typedMessage(MessageHybridResponseSize, MessageResponseType, false), zeroHash},
		{"init header range", "h1=100-200\nh2=300\nh3=400\nh4=500\n", typedMessage(MessageHybridInitiationSize, MessageInitiationType, false), zeroHash},
		{"response header range", "h1=100\nh2=300-400\nh3=500\nh4=600\n", typedMessage(MessageHybridResponseSize, MessageResponseType, false), zeroHash},
		{"header protection keystream", "", typedMessage(MessageHybridInitiationSize, MessageInitiationType, false), []byte{1, 0, 0, 0, 0, 0, 0, 0}},
	}
	for _, c := range cases {
		dev := newClassifyDevice(t, c.obfuscation)
		size, typ, _ := dev.DeterminePacketTypeAndPadding(c.packet, c.hash)
		if typ != MessageUnknownType && size != MessageInitiationSize && size != MessageResponseSize {
			t.Errorf("%s: hybrid message claimed under AmneziaWG: size %d type %d", c.name, size, typ)
		}
		if size == MessageHybridInitiationSize || size == MessageHybridResponseSize {
			t.Errorf("%s: hybrid size returned under AmneziaWG: %d", c.name, size)
		}
	}

	// the AmneziaWG classic case is unchanged: s1 padding + classic initiation
	dev := newClassifyDevice(t, "s1=16\n")
	packet := make([]byte, 16+MessageInitiationSize)
	binary.LittleEndian.PutUint32(packet[16:], MessageInitiationType)
	size, typ, padding := dev.DeterminePacketTypeAndPadding(packet, zeroHash)
	if size != MessageInitiationSize || typ != MessageInitiationType || padding != 16 {
		t.Errorf("AWG classic initiation: got size %d type %d padding %d", size, typ, padding)
	}
}

// Two plain devices with hybrid handshakes on both sides get a session and
// carry data in both directions.
func TestHybridHandshakeSessionBetweenPlainDevices(t *testing.T) {
	skA, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	skB, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pkA, pkB := skA.publicKey(), skB.publicKey()
	bindA, bindB := newChanBindPair()
	tunA, tunB := newChanTun(), newChanTun()
	devA := NewDevice(context.Background(), tunA, bindA, NewLogger(LogLevelError, "devA: "), 1)
	devB := NewDevice(context.Background(), tunB, bindB, NewLogger(LogLevelError, "devB: "), 1)
	t.Cleanup(devA.Close)
	t.Cleanup(devB.Close)
	cfgA := fmt.Sprintf("private_key=%s\nreplace_peers=true\npublic_key=%s\nendpoint=127.0.0.1:2\nallowed_ip=%s/32\nhybrid=true\n",
		hex.EncodeToString(skA[:]), hex.EncodeToString(pkB[:]), testIPB)
	cfgB := fmt.Sprintf("private_key=%s\nreplace_peers=true\npublic_key=%s\nendpoint=127.0.0.1:1\nallowed_ip=%s/32\nhybrid=true\n",
		hex.EncodeToString(skB[:]), hex.EncodeToString(pkA[:]), testIPA)
	if err := devA.IpcSet(cfgA); err != nil {
		t.Fatalf("IpcSet A: %v", err)
	}
	if err := devB.IpcSet(cfgB); err != nil {
		t.Fatalf("IpcSet B: %v", err)
	}
	if err := devA.Up(); err != nil {
		t.Fatal(err)
	}
	if err := devB.Up(); err != nil {
		t.Fatal(err)
	}

	forward := buildIPv4Packet(testIPA, testIPB, 8)
	sendForward := func() { tunA.toDevice <- append([]byte(nil), forward...) }
	sendForward()
	awaitPacket(t, tunB, forward, sendForward)

	back := buildIPv4Packet(testIPB, testIPA, 8)
	sendBack := func() { tunB.toDevice <- append([]byte(nil), back...) }
	sendBack()
	awaitPacket(t, tunA, back, sendBack)

	peer := devA.LookupPeer(pkB)
	if peer == nil {
		t.Fatal("peer B not found on A")
	}
	keypair := peer.keypairs.Current()
	if keypair == nil || !keypair.isHybrid {
		t.Fatal("the session is not a hybrid one: the test no longer exercises hybrid handshakes")
	}
}
