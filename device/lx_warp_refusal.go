/* SPDX-License-Identifier: MIT
 *
 * lx: sing-box-lx SPEC 195 — WARP's refusal of a roamed session.
 *
 * Cloudflare WARP serves one address with many machines; a session lives on
 * the machine that did the handshake. After the client roams (new source
 * port), its transport packets may land on another machine, which answers
 * each of them with an undocumented 16-byte datagram instead of accepting the
 * roamed session:
 *
 *   byte  0     0xcf
 *   bytes 1-3   zero
 *   bytes 4-7   our receiver index, its first byte (the server's session
 *               counter) moved to the end; byte 4 is not known
 *   bytes 8-15  the counter of the packet it answers
 *
 * The receive path drops anything shorter than MinMessageSize unread, so the
 * peer saw silence until the keepalive + rekey timers started a handshake
 * 15 seconds later. A datagram that matches the current session of the peer it
 * came from now starts that handshake at once, through the regular rate limits
 * of SendHandshakeInitiation. The current keypair is kept: the refusal is not
 * authenticated, and the old session may still be good on the server.
 */

package device

import (
	"encoding/binary"
	"time"

	"github.com/sagernet/wireguard-go/conn"
)

const (
	warpRefusalSize = 16
	warpRefusalType = 0xcf

	// warpRefusalLogInterval limits the "not taken" log line per peer.
	warpRefusalLogInterval = 5 * time.Second
)

// isWarpRefusalCandidate tells a refusal by its size and first byte. The
// receive path hands over every datagram of warpRefusalSize, whatever its
// first byte, so that a change of the marker on the server side shows in the
// log instead of looking like the old silent pause.
func isWarpRefusalCandidate(packet []byte) bool {
	return len(packet) == warpRefusalSize && packet[0] == warpRefusalType
}

// warpRefusalMatches reports whether packet is WARP's refusal of the session
// whose receiver index is remoteIndex and in which sent packets were sent.
// Byte 4 of the refusal is not compared; a refusal that repeats our index
// unchanged is accepted too. The packet counter only has to be one we have
// already used.
func warpRefusalMatches(packet []byte, remoteIndex uint32, sent uint64) bool {
	if !isWarpRefusalCandidate(packet) {
		return false
	}
	var ours [4]byte
	binary.LittleEndian.PutUint32(ours[:], remoteIndex)
	r := packet[4:8]
	moved := r[1] == ours[1] && r[2] == ours[2] && r[3] == ours[0]
	same := r[0] == ours[0] && r[1] == ours[1] && r[2] == ours[2] && r[3] == ours[3]
	if !moved && !same {
		return false
	}
	return binary.LittleEndian.Uint64(packet[8:16]) <= sent
}

// handleWarpRefusal is called by RoutineReceiveIncoming for every datagram of
// warpRefusalSize.
func (device *Device) handleWarpRefusal(packet []byte, endpoint conn.Endpoint) {
	if endpoint == nil {
		return
	}
	var peers [4]*Peer
	matched := peers[:0]
	device.peers.RLock()
	for _, peer := range device.peers.keyMap {
		peer.endpoint.Lock()
		same := sameDestination(peer.endpoint.val, endpoint)
		peer.endpoint.Unlock()
		if same {
			matched = append(matched, peer)
		}
	}
	device.peers.RUnlock()

	for _, peer := range matched {
		peer.handleWarpRefusal(packet)
	}
}

func (peer *Peer) handleWarpRefusal(packet []byte) {
	if !peer.runningState.isRunning.Load() {
		return
	}
	keypair := peer.keypairs.Current()
	if keypair == nil {
		peer.logWarpRefusalIgnored(packet, nil)
		return
	}
	if !warpRefusalMatches(packet, keypair.remoteIndex, keypair.sendNonce.Load()) {
		peer.logWarpRefusalIgnored(packet, keypair)
		return
	}

	// The initiation leaves from its own goroutine: this one is waited for by
	// closeBindLocked under the net lock, which the send path needs too. One at
	// a time per peer, so a stream of refusals does not pile goroutines up.
	if !peer.warpRefusalSending.CompareAndSwap(false, true) {
		return
	}
	refusal := [warpRefusalSize]byte(packet) // the receive loop reuses its buffer
	go func() {
		defer peer.warpRefusalSending.Store(false)
		peer.startHandshakeOnRefusal(refusal, keypair.remoteIndex)
	}()
}

func (peer *Peer) startHandshakeOnRefusal(refusal [warpRefusalSize]byte, remoteIndex uint32) {
	if !peer.timersActive() {
		return // stopped or closed meanwhile
	}
	peer.handshake.mutex.RLock()
	before := peer.handshake.lastSentHandshake
	peer.handshake.mutex.RUnlock()

	peer.SendHandshakeInitiation(false)

	peer.handshake.mutex.RLock()
	after := peer.handshake.lastSentHandshake
	peer.handshake.mutex.RUnlock()
	if after.Equal(before) {
		return // rate-limited or a handshake already in flight
	}
	var ours [4]byte
	binary.LittleEndian.PutUint32(ours[:], remoteIndex)
	peer.device.log.Verbosef("%v - WARP refused session %x (refusal %x), handshake started", peer, ours[:], refusal[:])
}

// logWarpRefusalIgnored logs a 16-byte datagram from the peer's address that is
// not a refusal of its current session, at most once per
// warpRefusalLogInterval per peer: a change of the format on the server side
// would otherwise look like the old silent pause.
func (peer *Peer) logWarpRefusalIgnored(packet []byte, keypair *Keypair) {
	now := time.Now().UnixNano()
	last := peer.warpRefusalLogged.Load()
	if last != 0 && now-last < int64(warpRefusalLogInterval) {
		return
	}
	if !peer.warpRefusalLogged.CompareAndSwap(last, now) {
		return
	}
	if keypair == nil {
		peer.device.log.Verbosef("%v - Ignoring 16-byte datagram %x: no current session", peer, packet)
		return
	}
	var ours [4]byte
	binary.LittleEndian.PutUint32(ours[:], keypair.remoteIndex)
	peer.device.log.Verbosef("%v - Ignoring 16-byte datagram %x: not a refusal of session %x (sent %d)", peer, packet, ours[:], keypair.sendNonce.Load())
}
