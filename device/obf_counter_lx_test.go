package device

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sync"
	"testing"
)

func newCounterDevice(t *testing.T, bind *chanBind, templates string) *Device {
	t.Helper()
	private, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	device := NewDevice(context.Background(), newChanTun(), bind, NewLogger(LogLevelError, "counter: "), 1)
	t.Cleanup(device.Close)
	if err = device.IpcSet("private_key=" + hex.EncodeToString(private[:]) + "\n" + templates); err != nil {
		t.Fatal(err)
	}
	return device
}

// SPEC 209: one <c> in every packet, several in the second one, other tags
// around; I3 is unset and does not count.
const counterTemplates = "i1=<b 0xc0ff><c><r 3>\ni2=<c><t><c><rd 2><c>\ni4=<rc 5><c>\ni5=<c>\n"

// checkCounterBurst checks four packets of counterTemplates and returns the
// first value of the counter.
func checkCounterBurst(packets [][]byte) (uint32, error) {
	if len(packets) != 4 {
		return 0, fmt.Errorf("%d packets, want 4", len(packets))
	}
	for i, size := range []int{9, 18, 9, 4} {
		if len(packets[i]) != size {
			return 0, fmt.Errorf("packet %d has %d bytes, want %d", i, len(packets[i]), size)
		}
	}
	if !bytes.Equal(packets[0][:2], []byte{0xc0, 0xff}) {
		return 0, fmt.Errorf("packet 0 begins with %x", packets[0][:2])
	}
	first := binary.BigEndian.Uint32(packets[0][2:])
	for _, at := range []struct{ packet, offset int }{{1, 0}, {1, 8}, {1, 14}, {2, 5}, {3, 0}} {
		got := binary.BigEndian.Uint32(packets[at.packet][at.offset:])
		if got != first+uint32(at.packet) {
			return 0, fmt.Errorf("packet %d offset %d: %d, want %d", at.packet, at.offset, got, first+uint32(at.packet))
		}
	}
	return first, nil
}

// On the wire of one handshake the counter grows by one with every packet.
func TestCounterTagOnTheWire(t *testing.T) {
	bindA, bindB := newChanBindPair()
	device := newCounterDevice(t, bindA, counterTemplates+"jc=2\njmin=30\njmax=30\n")
	remote, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	public := remote.publicKey()
	if err = device.IpcSet("public_key=" + hex.EncodeToString(public[:]) + "\nendpoint=127.0.0.1:2\nallowed_ip=0.0.0.0/0\n"); err != nil {
		t.Fatal(err)
	}
	if err = device.Up(); err != nil {
		t.Fatal(err)
	}
	if err = device.LookupPeer(public).SendHandshakeInitiation(false); err != nil {
		t.Fatal(err)
	}
	var packets [][]byte
	for range 4 + 2 + 1 { // templates, junk, initiation
		packets = append(packets, <-bindB.rx)
	}
	if _, err = checkCounterBurst(packets[:4]); err != nil {
		t.Fatal(err)
	}
	if len(packets[6]) != MessageInitiationSize {
		t.Fatalf("the initiation has %d bytes", len(packets[6]))
	}
}

// Every handshake starts from its own random value, also when many run at once
// and the templates change under them (run with -race).
func TestCounterTagConcurrent(t *testing.T) {
	bind, _ := newChanBindPair()
	device := newCounterDevice(t, bind, counterTemplates)
	var (
		wg     sync.WaitGroup
		access sync.Mutex
	)
	starts := make(map[uint32]bool)
	const workers, bursts = 8, 50
	for range workers {
		wg.Go(func() {
			for range bursts {
				first, err := checkCounterBurst(device.staticPackets())
				if err != nil {
					t.Error(err)
					return
				}
				access.Lock()
				starts[first] = true
				access.Unlock()
			}
		})
	}
	wg.Go(func() {
		for range bursts {
			if err := device.IpcSet(counterTemplates); err != nil {
				t.Error(err)
			}
		}
	})
	wg.Wait()
	if len(starts) < workers*bursts-2 {
		t.Fatalf("%d different starts of %d", len(starts), workers*bursts)
	}
}

// The counter wraps, and only the <c> tags take it.
func TestCounterTagWrap(t *testing.T) {
	chain, err := newObfChain("<c><b 0x01><c>")
	if err != nil {
		t.Fatal(err)
	}
	counter := ^uint32(0)
	if got := chain.buildPacket(counter); !bytes.Equal(got, []byte{255, 255, 255, 255, 1, 255, 255, 255, 255}) {
		t.Fatalf("%x", got)
	}
	counter++
	if got := chain.buildPacket(counter); !bytes.Equal(got, []byte{0, 0, 0, 0, 1, 0, 0, 0, 0}) {
		t.Fatalf("%x", got)
	}
}
