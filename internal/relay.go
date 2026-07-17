package internal

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
)

// RelayServer copies wireguard datagrams between a tcp conn and a udp socket.
// The tcp side frames each datagram with a 2 byte length prefix, tcp
// segmentation mangles them otherwise.
func RelayServer(tcpConn net.Conn, udpConn *net.UDPConn, addr net.Addr) error {
	done := make(chan error, 1)
	// tcp to udp
	go func() {
		defer udpConn.Close()
		br := bufio.NewReaderSize(tcpConn, 1<<16)
		var hdr [2]byte
		buf := make([]byte, 1<<16)
		for {
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				done <- err
				return
			}
			n := int(binary.BigEndian.Uint16(hdr[:]))
			if _, err := io.ReadFull(br, buf[:n]); err != nil {
				done <- err
				return
			}
			if _, err := udpConn.WriteTo(buf[:n], addr); err != nil {
				done <- err
				return
			}
		}
	}()
	// udp to tcp
	utb := make([]byte, 2+65535)
	for {
		n, err := udpConn.Read(utb[2:])
		if err != nil {
			break
		}
		binary.BigEndian.PutUint16(utb[:2], uint16(n))
		if _, err := tcpConn.Write(utb[:2+n]); err != nil {
			break
		}
	}
	tcpConn.Close()
	return <-done
}
