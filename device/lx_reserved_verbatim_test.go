/* SPDX-License-Identifier: MIT
 *
 * lx: sing-box-lx SPEC 026 — with a "reserved" value set for the endpoint
 * (Cloudflare WARP) the bind stamps bytes 1-3 of WireGuard messages only. The
 * AmneziaWG decoys and junk that precede the initiation are not WireGuard
 * messages and reach the wire as configured: a decoy that imitates QUIC keeps
 * its version bytes.
 */

package device

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/wireguard-go/conn"
)

func TestLXReservedLeavesBurstVerbatim(t *testing.T) {
	skA, err := newPrivateKey()
	if err != nil {
		t.Fatalf("newPrivateKey A: %v", err)
	}
	skB, err := newPrivateKey()
	if err != nil {
		t.Fatalf("newPrivateKey B: %v", err)
	}
	pkB := skB.publicKey()

	// The server side is a plain socket: the test reads what reaches the wire.
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { server.Close() })
	serverAddr := server.LocalAddr().(*net.UDPAddr).AddrPort()

	// A QUIC long header: flags, then the four bytes of version 1. Bytes 1-3
	// are exactly the ones a "reserved" stamp would replace.
	i1 := []byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x11, 0x22, 0x33, 0x44}
	reserved := [3]byte{0xa1, 0xb2, 0xc3}

	bind := conn.NewStdNetBind(nil)
	bind.SetReservedForEndpoint(netip.AddrPortFrom(serverAddr.Addr().Unmap(), serverAddr.Port()), reserved)
	dev := NewDevice(context.Background(), newChanTun(), bind, NewLogger(LogLevelError, "dev: "), 1)
	t.Cleanup(dev.Close)

	cfg := fmt.Sprintf(
		"private_key=%s\njc=2\njmin=16\njmax=16\ni1=<b 0x%s>\nreplace_peers=true\npublic_key=%s\nendpoint=%s\nallowed_ip=%s/32\n",
		hex.EncodeToString(skA[:]), hex.EncodeToString(i1), hex.EncodeToString(pkB[:]), serverAddr, testIPB)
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
	if err := peer.SendHandshakeInitiation(false); err != nil {
		t.Fatalf("SendHandshakeInitiation: %v", err)
	}

	// i1, two junk datagrams, the initiation.
	var datagrams [][]byte
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	for len(datagrams) < 4 {
		buffer := make([]byte, 2048)
		n, _, err := server.ReadFromUDP(buffer)
		if err != nil {
			t.Fatalf("read datagram %d: %v", len(datagrams), err)
		}
		datagrams = append(datagrams, buffer[:n])
	}
	if !bytes.Equal(datagrams[0], i1) {
		t.Fatalf("i1 on the wire is %x, configured %x", datagrams[0], i1)
	}
	for index := 1; index <= 2; index++ {
		if len(datagrams[index]) != 16 {
			t.Fatalf("datagram %d is %d bytes, want the 16-byte junk", index, len(datagrams[index]))
		}
		if bytes.Equal(datagrams[index][1:4], reserved[:]) {
			t.Fatalf("junk datagram %d carries the reserved bytes: %x", index, datagrams[index])
		}
	}
	initiation := datagrams[3]
	if len(initiation) != MessageInitiationSize {
		t.Fatalf("last datagram is %d bytes, want the %d-byte initiation", len(initiation), MessageInitiationSize)
	}
	if initiation[0] != 1 || !bytes.Equal(initiation[1:4], reserved[:]) {
		t.Fatalf("initiation starts with %x, want type 1 followed by reserved %x", initiation[:4], reserved)
	}
}
