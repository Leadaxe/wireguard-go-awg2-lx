/* SPDX-License-Identifier: MIT
 *
 * lx: SPEC 041 — passive self-heal for a dead per-flow path (an expired NAT
 * mapping or a poisoned DPI flow entry that pins every retry to the same dead
 * 5-tuple until a manual reconnect). One mechanism — reopen the bind (fresh
 * ephemeral port when allowed) and re-initiate — with three triggers sharing
 * one debounce window:
 *
 *   giveup — the handshake retry cycle exhausted (~90s of unanswered
 *            initiations under traffic demand); safety net, covers every path.
 *            Re-initiates only while traffic still asks for the tunnel;
 *            otherwise the next packet starts the cycle on the new socket;
 *   early  — >=3 unanswered initiations against a provably dead session
 *            (see sessionProvablyDead): no point waiting out the rest of the
 *            cycle, rebind at ~15s instead of ~90s;
 *   nudge  — the consumer reports "device woke up" via
 *            Device.RebindIfSessionStale (wired through sing-box libbox);
 *            heals without waiting for traffic demand at all.
 *
 * No trigger restarts the cycle by itself: after the give-up a peer without
 * traffic is silent, as in upstream.
 *
 * Zero cost while healthy: no timers, no goroutines — triggers 1-2 live in
 * the existing retry cycle, trigger 3 is paid by the caller. The state lives
 * in Device.giveUpRebind (device.go). It is off by default; a consumer opts in
 * with SetGiveUpRebind, and sing-box decides freshPort from whether the user
 * pinned listen_port. Binds that cannot survive a Close/Open cycle (Tailscale
 * magicsock) must stay opted out.
 */

package device

import "time"

// earlyGiveUpMinAttempts is the number of unanswered initiations (retry timer
// expiries) after which a provably dead session is rebound early instead of
// waiting out the full RekeyAttemptTime cycle: ~15s at RekeyTimeout=5s.
const earlyGiveUpMinAttempts = 3

// triggerGiveUpIdle is the give-up of a cycle no traffic waits for any more:
// the socket is reopened, the initiation is left to the next packet.
const triggerGiveUpIdle = "giveup, no traffic"

// SetGiveUpRebind configures the self-heal (see the giveUpRebind field
// comment in device.go). freshPort must be false when the user pinned an
// explicit listen_port: the pinned port is preserved, at the cost of the
// rebind not changing the 5-tuple.
func (device *Device) SetGiveUpRebind(enabled, freshPort bool) {
	device.giveUpRebind.enabled.Store(enabled)
	device.giveUpRebind.freshPort.Store(freshPort)
}

// handleHandshakeGiveUp is invoked from the give-up branch of
// expiredRetransmitHandshake: ~90s of initiations went unanswered, so the
// current socket's 5-tuple is proven dead. Without traffic since the last retry
// the socket is only reopened: re-initiating here would start a cycle that ends
// in the next give-up, so a peer with a dead server would send initiations and
// reopen the socket forever.
func (device *Device) handleHandshakeGiveUp(peer *Peer) {
	if peer.timers.handshakeDemand.Swap(false) {
		device.selfHealRebind("giveup", peer)
	} else {
		device.selfHealRebind(triggerGiveUpIdle, peer)
	}
}

// maybeEarlyGiveUpRebind is invoked from the RETRY branch of
// expiredRetransmitHandshake. Once enough initiations went unanswered AND the
// session is provably dead there is nothing left to protect — rebind now, at
// ~15s instead of ~90s. A live session with transient packet loss fails
// sessionProvablyDead and keeps byte-for-byte upstream behaviour; the shared
// debounce means this also suppresses the giveup rebind of the same series.
//
// Reports whether a rebind was scheduled. When it was, the rebind owns this
// retry's initiation and the caller must not send its own: two initiations
// leaving back to back carry the same whitened timestamp, the responder
// answers the first and drops the second as a replay, while the initiator
// already holds the second one's state — the answer matches nothing and the
// tunnel waits out another retransmit.
func (device *Device) maybeEarlyGiveUpRebind(peer *Peer) bool {
	if peer.timers.handshakeAttempts.Load() < earlyGiveUpMinAttempts {
		return false
	}
	if !device.sessionProvablyDead(peer) {
		return false
	}
	return device.selfHealRebind("early", peer)
}

// sessionProvablyDead reports whether the peer's session is beyond saving: no
// live keypair, or the last successful handshake is older than
// RejectAfterTime (the keys are invalid after that, so a rebind loses
// nothing). The stale predicate shared by the early and nudge triggers.
func (device *Device) sessionProvablyDead(peer *Peer) bool {
	if peer.keypairs.Current() == nil {
		return true
	}
	return time.Since(time.Unix(0, peer.lastHandshakeNano.Load())) > device.keychainExpireTime()
}

// RebindIfSessionStale is the wake-nudge entry (trigger 3): the consumer
// observed a device wake-up and asks for an immediate heal instead of waiting
// for traffic demand to walk the retry cycle. If any running peer's session
// is provably dead the bind is reopened once (shared debounce) and every such
// peer re-initiates immediately; a healthy device is a no-op. Returns whether
// a rebind was actually scheduled. Never blocks on the rebind itself — the
// heavy part runs in a goroutine (see selfHealRebind). On a down or closed
// device it is a no-op, so callers racing idle-suspend or Close are safe.
func (device *Device) RebindIfSessionStale() bool {
	if !device.giveUpRebind.enabled.Load() || !device.isUp() {
		return false
	}
	var stale []*Peer
	device.peers.RLock()
	for _, peer := range device.peers.keyMap {
		if peer.runningState.isRunning.Load() && device.sessionProvablyDead(peer) {
			stale = append(stale, peer)
		}
	}
	device.peers.RUnlock()
	if len(stale) == 0 {
		return false
	}
	return device.selfHealRebind("nudge", stale...)
}

// selfHealRebind is the shared action behind all three triggers. Runs the
// heavy part in a goroutine so a timer callback (or a nudge caller) never
// blocks on BindUpdate's worker drain. Debounced to one rebind per
// RekeyAttemptTime per device across ALL triggers (CAS on `last` settles
// concurrent multi-peer races): an early rebind at ~15s suppresses the giveup
// rebind of the same failed series at ~90s. On a down or closed device
// BindUpdate does not reopen the socket, so a rebind racing idle-suspend
// (SPEC 020) or Close degrades to a no-op.
func (device *Device) selfHealRebind(trigger string, peers ...*Peer) bool {
	if !device.giveUpRebind.enabled.Load() {
		return false
	}
	if device.isClosed() {
		return false
	}
	now := time.Now().Unix()
	last := device.giveUpRebind.last.Load()
	if now-last < int64(RekeyAttemptTime/time.Second) {
		return false
	}
	if !device.giveUpRebind.last.CompareAndSwap(last, now) {
		return false
	}
	fresh := device.giveUpRebind.freshPort.Load()
	go func() {
		started := time.Now()
		if fresh {
			device.net.Lock()
			device.net.port = 0
			device.net.Unlock()
		}
		if err := device.BindUpdate(); err != nil {
			device.log.Errorf("%v - Failed self-heal rebind (trigger=%s): %v", peers[0], trigger, err)
			if trigger == "early" {
				// The retry branch left its initiation to this rebind (see
				// maybeEarlyGiveUpRebind). Send it as the retry it stands in
				// for, so the retransmit timer is re-armed and the cycle
				// keeps walking towards the give-up trigger.
				for _, peer := range peers {
					peer.SendHandshakeInitiation(true)
				}
			}
			return
		}
		device.log.Verbosef("%v - Rebound socket for self-heal (trigger=%s, fresh port=%v)", peers[0], trigger, fresh)
		for _, peer := range peers {
			if trigger == triggerGiveUpIdle && !peer.timers.retransmitHandshake.IsPending() {
				// No packet has asked for the tunnel since the give-up. If one
				// has, its initiation may have left on the closed socket and is
				// repeated below like any other.
				continue
			}
			// An initiation sent shortly before the rebind left on the socket
			// that was just closed, so its answer can never arrive; without
			// this the rekeyMinTimeout rate limit would swallow the immediate
			// re-initiation and the tunnel would wait for the retransmit timer
			// (the nudge case: an app sends on wake, the nudge lands a moment
			// later). Same back-dating as Peer.Start and ExpireCurrentKeypairs.
			// An initiation stamped after the rebind began waited for it in
			// SendBuffers and left on the new socket: it stands, and a second
			// one on its heels would only be dropped as a replay.
			peer.handshake.mutex.Lock()
			voided := peer.handshake.lastSentHandshake.Before(started)
			if voided {
				peer.handshake.lastSentHandshake = time.Now().Add(-(device.rekeyMinTimeout() + time.Second))
			}
			peer.handshake.mutex.Unlock()
			if voided {
				// The voided initiation armed the retransmit timer, and
				// SendHandshakeInitiation(false) leaves a pending cycle to
				// that timer (the demand guard in send.go), which would
				// swallow this re-initiation (nudge: the cycle is pending
				// while the wake-up lands). The cycle belonged to the closed
				// socket: end it, the initiation below starts a new one and
				// re-arms the timer. Not done for an initiation stamped after
				// the rebind began: it stands, with its timer.
				peer.timers.retransmitHandshake.Del()
			}
			// The early trigger stands in for a retry of the running cycle: it
			// must not restart the attempt count, or the cycle never reaches
			// the give-up.
			peer.SendHandshakeInitiation(trigger == "early")
		}
	}()
	return true
}
