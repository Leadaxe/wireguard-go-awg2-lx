/* SPDX-License-Identifier: MIT
 *
 * lx: SPEC 041 — unit tests for the give-up rebind mechanics on top of the
 * self-heal harness (lx_giveup_selfheal_test.go): fresh vs pinned port,
 * debounce, and disabled = upstream parity. These use the post-fix API
 * (SetGiveUpRebind) and are NOT expected to compile on the pre-fix base.
 */

package device

import (
	"testing"
	"time"
)

func waitOpens(t *testing.T, bind *gateBind, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for bind.openCount() < want {
		if time.Now().After(deadline) {
			t.Fatalf("bind reopened %d times, want %d", bind.openCount(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Fresh mode (listen_port not pinned): the rebind must ask the OS for a new
// ephemeral port — Open is called with port 0.
func TestGiveUpRebindFreshPort(t *testing.T) {
	pair := newGiveUpPair(t, false)
	pair.devA.SetGiveUpRebind(true, true)

	triggerGiveUp(t, pair.devA, pair.pkB)
	waitOpens(t, pair.bindA, 2)

	ports := pair.bindA.portsSnapshot()
	if ports[1] != 0 {
		t.Fatalf("rebind requested port %d, want 0 (fresh ephemeral)", ports[1])
	}
}

// Pinned mode (explicit listen_port): the rebind must keep the current port.
// chanBind.Open reports its source id (1) as the actual port, so the device
// stores net.port=1 after the first Open and must reuse it.
func TestGiveUpRebindPinnedPortPreserved(t *testing.T) {
	pair := newGiveUpPair(t, false)
	pair.devA.SetGiveUpRebind(true, false)

	triggerGiveUp(t, pair.devA, pair.pkB)
	waitOpens(t, pair.bindA, 2)

	ports := pair.bindA.portsSnapshot()
	if ports[1] != 1 {
		t.Fatalf("rebind requested port %d, want 1 (pinned)", ports[1])
	}
}

// A second give-up inside the debounce window must not rebind again.
func TestGiveUpRebindDebounce(t *testing.T) {
	pair := newGiveUpPair(t, false)

	triggerGiveUp(t, pair.devA, pair.pkB)
	waitOpens(t, pair.bindA, 2)

	triggerGiveUp(t, pair.devA, pair.pkB)
	time.Sleep(300 * time.Millisecond)
	if got := pair.bindA.openCount(); got != 2 {
		t.Fatalf("debounce failed: bind opened %d times, want 2", got)
	}
}

// Disabled: the give-up branch must behave exactly like upstream — flush and
// stop, no rebind.
func TestGiveUpRebindDisabled(t *testing.T) {
	pair := newGiveUpPair(t, false)
	pair.devA.SetGiveUpRebind(false, false)

	triggerGiveUp(t, pair.devA, pair.pkB)
	time.Sleep(300 * time.Millisecond)
	if got := pair.bindA.openCount(); got != 1 {
		t.Fatalf("disabled mechanism still rebound: %d opens, want 1", got)
	}
}

func (b *gateBind) sendCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sends
}

// expireRetransmit plays one expiry of the retransmit timer: the clocks of the
// rate limit and of the rebind debounce move on by one retry interval, the
// timer is no longer pending. It returns once a rebind this expiry scheduled
// has settled. Reports false when no cycle is running.
func expireRetransmit(t *testing.T, pair *giveUpPair, peer *Peer) bool {
	t.Helper()
	if !peer.timers.retransmitHandshake.IsPending() {
		return false
	}
	peer.timers.retransmitHandshake.Del()
	peer.handshake.mutex.Lock()
	peer.handshake.lastSentHandshake = peer.handshake.lastSentHandshake.Add(-2 * RekeyTimeout)
	peer.handshake.mutex.Unlock()
	last := pair.devA.giveUpRebind.last.Add(-int64(RekeyTimeout / time.Second))
	opens := pair.bindA.openCount()
	expiredRetransmitHandshake(peer)
	if pair.devA.giveUpRebind.last.Load() != last {
		waitOpens(t, pair.bindA, opens+1)
		time.Sleep(100 * time.Millisecond)
	}
	return true
}

func newDeadServerPair(t *testing.T) (*giveUpPair, *Peer) {
	t.Helper()
	pair := newGiveUpPair(t, false)
	pair.bindA.mu.Lock()
	pair.bindA.dropOpens = 1 << 30
	pair.bindA.mu.Unlock()
	pair.devA.giveUpRebind.last.Store(time.Now().Add(-RekeyAttemptTime - time.Second).Unix())
	pair.tunA.toDevice <- buildIPv4Packet(testIPA, testIPB, 8)
	peer := peerOf(t, pair.devA, pair.pkB)
	for deadline := time.Now().Add(2 * time.Second); !peer.timers.retransmitHandshake.IsPending(); {
		if time.Now().After(deadline) {
			t.Fatal("traffic did not start a handshake cycle")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return pair, peer
}

// A dead server and a single packet: the cycle, with its early rebind, ends in
// the give-up and the device falls silent. Self-heal must not keep the cycle
// alive by itself, neither from the early trigger nor from the give-up.
func TestSelfHealSilentWithoutTraffic(t *testing.T) {
	pair, peer := newDeadServerPair(t)

	expiries := 0
	for expireRetransmit(t, pair, peer) {
		if expiries++; expiries > MaxTimerHandshakes+2 {
			t.Fatalf("the handshake cycle still runs after %d retries without traffic", expiries)
		}
	}
	opens, sends := pair.bindA.openCount(), pair.bindA.sendCount()
	if opens < 2 {
		t.Fatal("the dead cycle never reopened the socket")
	}
	time.Sleep(300 * time.Millisecond)
	if got := pair.bindA.sendCount(); got != sends {
		t.Fatalf("%d datagrams sent after the give-up without traffic, want none", got-sends)
	}
	if got := pair.bindA.openCount(); got != opens {
		t.Fatalf("socket reopened %d times after the give-up without traffic, want none", got-opens)
	}

	// Traffic comes back: a new cycle, a new rebind.
	pair.tunA.toDevice <- buildIPv4Packet(testIPA, testIPB, 8)
	for deadline := time.Now().Add(2 * time.Second); !peer.timers.retransmitHandshake.IsPending(); {
		if time.Now().After(deadline) {
			t.Fatal("traffic after the give-up did not start a new cycle")
		}
		time.Sleep(5 * time.Millisecond)
	}
	for i := 0; i < MaxTimerHandshakes && pair.bindA.openCount() == opens; i++ {
		expireRetransmit(t, pair, peer)
	}
	if pair.bindA.openCount() == opens {
		t.Fatal("the new cycle never reopened the socket")
	}
}

// giveUpNow fires the give-up of the running cycle outside the debounce window.
func giveUpNow(t *testing.T, pair *giveUpPair, peer *Peer) {
	t.Helper()
	pair.devA.giveUpRebind.last.Store(time.Now().Add(-RekeyAttemptTime - time.Minute).Unix())
	peer.timers.handshakeAttempts.Store(MaxTimerHandshakes + 1)
	expireRetransmit(t, pair, peer)
}

// The give-up reopens the socket either way; the initiation follows at once
// only while traffic keeps asking for the tunnel.
func TestGiveUpReinitiatesOnlyUnderTraffic(t *testing.T) {
	t.Run("no traffic", func(t *testing.T) {
		pair, peer := newDeadServerPair(t)
		sends := pair.bindA.sendCount()
		giveUpNow(t, pair, peer)
		if got := pair.bindA.openCount(); got != 2 {
			t.Fatalf("%d opens after the give-up, want 2", got)
		}
		if got := pair.bindA.sendCount(); got != sends || peer.timers.retransmitHandshake.IsPending() {
			t.Fatalf("the give-up started a new cycle without traffic (%d datagrams)", got-sends)
		}
	})
	t.Run("traffic", func(t *testing.T) {
		pair, peer := newDeadServerPair(t)
		sends := pair.bindA.sendCount()
		peer.SendStagedPackets(0) // what every further packet does while the cycle runs
		giveUpNow(t, pair, peer)
		if got := pair.bindA.sendCount(); got != sends+1 || !peer.timers.retransmitHandshake.IsPending() {
			t.Fatalf("%d initiations after a give-up under traffic, want 1", got-sends)
		}
	})
}
