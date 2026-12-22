/* SPDX-License-Identifier: MIT
 *
 * lx: the per-endpoint reserved table is written on every handshake of a
 * domain peer (the endpoint resolver re-registers the resolved addresses)
 * while the receive goroutines ask hasReserved() per packet. Reading the table
 * there without the lock ends the process: "concurrent map iteration and map
 * write" is a runtime fatal, not a panic. Run under -race.
 */

package conn

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestStdNetBindReservedWriteWhileReceiving(t *testing.T) {
	b := stdNetBindForTest(t)
	receivers, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	b.SetReservedForEndpoint(netip.MustParseAddrPort("192.0.2.1:2408"), [3]byte{1, 2, 3})

	received := make(chan struct{}, 1)
	var readers sync.WaitGroup
	for _, receive := range receivers {
		readers.Add(1)
		go func() {
			defer readers.Done()
			batchSize := b.BatchSize()
			bufs := make([][]byte, batchSize)
			for i := range bufs {
				bufs[i] = make([]byte, 2048)
			}
			sizes := make([]int, batchSize)
			endpoints := make([]Endpoint, batchSize)
			for {
				count, err := receive(bufs, sizes, endpoints)
				if err != nil {
					return
				}
				for i := range count {
					if sizes[i] > 3 && (bufs[i][1] != 0 || bufs[i][2] != 0 || bufs[i][3] != 0) {
						t.Errorf("reserved bytes not cleared: % x", bufs[i][:4])
					}
				}
				if count > 0 {
					select {
					case received <- struct{}{}:
					default:
					}
				}
			}
		}()
	}

	sender, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		b.Close()
		t.Fatal(err)
	}
	defer sender.Close()
	deadline := time.After(10 * time.Second)
	for i := range 200 {
		b.SetReservedForEndpoint(netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 2408), [3]byte{1, 2, 3})
		if _, err = sender.Write([]byte{4, 1, 2, 3, 5}); err != nil {
			t.Error(err)
			break
		}
		if i%20 == 0 {
			select {
			case <-received:
			case <-deadline:
				t.Error("no datagram received")
			}
		}
	}
	b.Close()
	readers.Wait()
}
