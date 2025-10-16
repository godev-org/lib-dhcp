package dhcp

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/mdlayher/packet"
	"golang.org/x/sys/unix"
)

func ParseValidIfaceMAC(s string) (net.HardwareAddr, error) {
	m, err := net.ParseMAC(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if len(m) != 6 {
		return nil, errors.New("must be a 6-byte MAC (EUI-48)")
	}
	if m[0]&0x01 == 1 {
		return nil, errors.New("multicast address (LSB of first byte is 1), not valid as interface MAC")
	}

	allZero := true
	allFF := true
	for _, b := range m {
		if b != 0x00 {
			allZero = false
		}
		if b != 0xFF {
			allFF = false
		}
	}
	if allZero {
		return nil, errors.New("all-zero MAC is invalid")
	}
	if allFF {
		return nil, errors.New("all-FF MAC is invalid")
	}
	return m, nil
}

func AcquireIP(ifi net.Interface, macStr string, timeout time.Duration) (net.IP, error) {
	mac, err := ParseValidIfaceMAC(macStr)
	if err != nil || len(mac) == 0 {
		return nil, fmt.Errorf("MAC format is invalid: %s", macStr)
	}

	SetPromisc(ifi.Name, true)

	conn, err := packet.Listen(&ifi, packet.Raw, int(unix.ETH_P_ALL), nil)
	if err != nil {
		return nil, fmt.Errorf("packet.Listen failed: %v", err)
	}
	defer conn.Close()

	if err := conn.SetPromiscuous(true); err != nil {
		return nil, fmt.Errorf("failed to enable promiscuous: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var xid dhcpv4.TransactionID
	var r32 uint32
	_ = binary.Read(rand.Reader, binary.BigEndian, &r32)
	binary.BigEndian.PutUint32(xid[:], r32)

	discover, err := dhcpv4.NewDiscovery(mac,
		dhcpv4.WithRequestedOptions(
			dhcpv4.OptionSubnetMask,
			dhcpv4.OptionRouter,
			dhcpv4.OptionDomainNameServer,
		),
		dhcpv4.WithTransactionID(xid),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to construct DISCOVER: %v", err)
	}

	discover.SetBroadcast()

	if err := sendDHCPFrame(conn, mac, broadcastMAC(), discover.ToBytes()); err != nil {
		return nil, err
	}

	offer := waitDHCP(ctx, conn, xid, mac, dhcpv4.MessageTypeOffer)
	if offer == nil {
		return nil, fmt.Errorf("timeout waiting for DHCP offer")
	}

	req, err := dhcpv4.NewRequestFromOffer(offer,
		dhcpv4.WithHwAddr(mac),
		dhcpv4.WithTransactionID(xid),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to construct REQUEST: %v", err)
	}

	sendDHCPFrame(conn, mac, broadcastMAC(), req.ToBytes())

	ack := waitDHCP(ctx, conn, xid, mac, dhcpv4.MessageTypeAck)
	if ack == nil {
		return nil, fmt.Errorf("timeout waiting for DHCP ACK")
	}

	ip := ack.YourIPAddr
	if ip == nil || ip.IsUnspecified() {
		return nil, fmt.Errorf("ACK returns invalid IP")
	}
	return ip, nil
}

func sendDHCPFrame(conn net.PacketConn, srcMAC, dstMAC net.HardwareAddr, dhcpPayload []byte) error {
	buf := gopacket.NewSerializeBuffer()

	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       dstMAC,
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		SrcIP:    net.IPv4zero,
		DstIP:    net.IPv4bcast,
		Protocol: layers.IPProtocolUDP,
	}
	udp := &layers.UDP{
		SrcPort: layers.UDPPort(68),
		DstPort: layers.UDPPort(67),
	}
	_ = udp.SetNetworkLayerForChecksum(ip)

	opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload(dhcpPayload)); err != nil {
		return fmt.Errorf("failure to sequence DHCP frames: %v", err)
	}

	dst := &packet.Addr{HardwareAddr: dstMAC}
	if _, err := conn.WriteTo(buf.Bytes(), dst); err != nil {
		return fmt.Errorf("failed to send DHCP frame: %v", err)
	}

	return nil
}

func waitDHCP(ctx context.Context, conn net.PacketConn, xid dhcpv4.TransactionID, chaddr net.HardwareAddr, want dhcpv4.MessageType) *dhcpv4.DHCPv4 {

	buf := make([]byte, 8192)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				continue
			}
		}
		b := buf[:n]
		for i := 0; i+20 <= len(b); i++ {
			vihl := b[i]
			if vihl>>4 != 4 {
				continue
			}
			ihl := int(vihl&0x0F) * 4
			if ihl < 20 || i+ihl+8 > len(b) {
				continue
			}
			totalLen := int(binary.BigEndian.Uint16(b[i+2:]))
			if totalLen < ihl+8 || i+totalLen > len(b) {
				continue
			}
			if b[i+9] != 17 {
				continue
			}
			if frag := binary.BigEndian.Uint16(b[i+6:]); frag&0x1FFF != 0 {
				continue
			}

			udpOff := i + ihl
			sport := binary.BigEndian.Uint16(b[udpOff:])
			dport := binary.BigEndian.Uint16(b[udpOff+2:])
			if sport != 67 || dport != 68 {
				continue
			}
			udplen := int(binary.BigEndian.Uint16(b[udpOff+4:]))
			if udplen < 8 || udpOff+udplen > i+totalLen || udpOff+udplen > len(b) {
				continue
			}

			payload := b[udpOff+8 : udpOff+udplen]

			if len(payload) < 240 ||
				payload[236] != 99 || payload[237] != 130 ||
				payload[238] != 83 || payload[239] != 99 {
				continue
			}

			pkt, err := dhcpv4.FromBytes(payload)
			if err != nil {
				continue
			}
			if pkt.TransactionID != xid {
				continue
			}
			if !hwPrefixEqual(pkt.ClientHWAddr, chaddr) {
				continue
			}
			if pkt.MessageType() == want {
				return pkt
			}
		}

		select {
		case <-ctx.Done():
			return nil
		default:
		}
	}
}

func broadcastMAC() net.HardwareAddr {
	return net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
}

func hwPrefixEqual(a, b net.HardwareAddr) bool {
	n := 6
	if len(a) < n || len(b) < n {
		return false
	}
	for i := range n {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
