/* SPDX-License-Identifier: MIT
 *
 * lx: the pending-cycle guard in SendHandshakeInitiation (demand leaves a
 * pending handshake cycle to the retry timer) must not swallow the
 * re-initiation that follows a self-heal rebind.
 */

package device

import (
	"testing"
	"time"
)

// TestNudgeReinitiatesDuringPendingCycle: the wake nudge lands while a
// handshake cycle is pending (the retry timer was armed by the initiation that
// just left on the soon-to-be-closed socket). After the rebind a new
// initiation goes out at once, with no further traffic (the tunnel may then
// complete and drop the timer, so only the initiation is asserted).
func TestNudgeReinitiatesDuringPendingCycle(t *testing.T) {
	pair := newGiveUpPair(t, true)

	pair.tunA.toDevice <- buildIPv4Packet(testIPA, testIPB, 8)
	peer := peerOf(t, pair.devA, pair.pkB)
	awaitInitiationSent(t, peer)
	if !peer.timers.retransmitHandshake.IsPending() {
		t.Fatal("retry timer not armed after the first initiation")
	}
	peer.handshake.mutex.RLock()
	before := peer.handshake.lastSentHandshake
	peer.handshake.mutex.RUnlock()

	if !pair.devA.RebindIfSessionStale() {
		t.Fatal("nudge on a cold session must rebind")
	}
	waitOpens(t, pair.bindA, 2)

	deadline := time.Now().Add(2 * time.Second)
	for {
		peer.handshake.mutex.RLock()
		after := peer.handshake.lastSentHandshake
		peer.handshake.mutex.RUnlock()
		if after.After(before) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no re-initiation after the nudge rebind: swallowed by the pending-cycle guard")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
