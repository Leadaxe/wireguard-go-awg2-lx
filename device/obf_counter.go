package device

// lx: sing-box-lx SPEC 209 — the packet counter <c> of AmneziaWG 1.5: 4 bytes,
// big-endian, as in amneziawg-linux-kernel-module (junk.c, send.c). There it
// starts from a random value at every handshake and grows by one with every
// packet sent from I1–I5, so it is a value of one burst and not a state of the
// device.

import (
	"encoding/binary"
	"errors"
)

type counterObf struct{}

func newCounterObf(val string) (obf, error) {
	if val != "" {
		return nil, errors.New("unexpected argument")
	}
	return counterObf{}, nil
}

// Obfuscate has no counter to write; buildPacket writes it.
func (counterObf) Obfuscate(dst, src []byte) { clear(dst) }

func (counterObf) Deobfuscate(dst, src []byte) bool { return true }

func (counterObf) ObfuscatedLen(n int) int { return 4 }

func (counterObf) DeobfuscatedLen(n int) int { return 0 }

// buildPacket builds a packet of I1–I5; counter goes into every <c> of it.
func (c *obfChain) buildPacket(counter uint32) []byte {
	packet := make([]byte, c.ObfuscatedLen(0))
	written := 0
	for _, o := range c.obfs {
		part := packet[written : written+o.ObfuscatedLen(0)]
		if _, isCounter := o.(counterObf); isCounter {
			binary.BigEndian.PutUint32(part, counter)
		} else {
			o.Obfuscate(part, nil)
		}
		written += len(part)
	}
	return packet
}

// staticPackets builds the packets of I1–I5 for one handshake.
func (device *Device) staticPackets() [][]byte {
	var packets [][]byte
	counter, _ := randUint32()
	for i := range device.ipackets {
		chain := device.ipackets[i].Load()
		if chain == nil {
			continue
		}
		packet := chain.buildPacket(counter)
		if len(packet) == 0 {
			continue
		}
		packets = append(packets, packet)
		counter++
	}
	return packets
}
