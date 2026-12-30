package tunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

const (
	recordTypeHandshake      = 22
	maxTLSRecordPayload      = 16384 + 2048
	maxClientHelloBytes      = 64 * 1024
	handshakeTypeClientHello = 1
)

var (
	errNotTLSHandshake  = errors.New("not a TLS handshake record")
	errClientHelloLarge = errors.New("client hello too large")
	errMalformedHello   = errors.New("malformed client hello")
)

func readClientHello(conn net.Conn) (string, []byte, error) {
	var raw []byte
	var handshake []byte
	for len(raw) < maxClientHelloBytes {
		var hdr [5]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return "", nil, err
		}
		if hdr[0] != recordTypeHandshake {
			return "", nil, errNotTLSHandshake
		}
		length := int(binary.BigEndian.Uint16(hdr[3:5]))
		if length <= 0 || length > maxTLSRecordPayload {
			return "", nil, fmt.Errorf("invalid TLS record length %d", length)
		}
		if len(raw)+len(hdr)+length > maxClientHelloBytes {
			return "", nil, errClientHelloLarge
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return "", nil, err
		}
		raw = append(raw, hdr[:]...)
		raw = append(raw, payload...)
		handshake = append(handshake, payload...)

		if len(handshake) >= 4 {
			if handshake[0] != handshakeTypeClientHello {
				return "", nil, errMalformedHello
			}
			msgLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
			if msgLen > maxClientHelloBytes {
				return "", nil, errClientHelloLarge
			}
			if len(handshake) >= 4+msgLen {
				sni, err := parseClientHelloBody(handshake[4 : 4+msgLen])
				if err != nil {
					return "", nil, err
				}
				return sni, raw, nil
			}
		}
	}
	return "", nil, errClientHelloLarge
}

func parseClientHelloBody(body []byte) (string, error) {
	if len(body) < 34 {
		return "", errMalformedHello
	}
	pos := 34

	if pos >= len(body) {
		return "", errMalformedHello
	}
	sessionIDLen := int(body[pos])
	pos++
	if pos+sessionIDLen > len(body) {
		return "", errMalformedHello
	}
	pos += sessionIDLen

	if pos+2 > len(body) {
		return "", errMalformedHello
	}
	cipherLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if cipherLen == 0 || cipherLen%2 != 0 || pos+cipherLen > len(body) {
		return "", errMalformedHello
	}
	pos += cipherLen

	if pos >= len(body) {
		return "", errMalformedHello
	}
	compLen := int(body[pos])
	pos++
	if compLen == 0 || pos+compLen > len(body) {
		return "", errMalformedHello
	}
	pos += compLen

	if pos == len(body) {
		return "", nil
	}
	if pos+2 > len(body) {
		return "", errMalformedHello
	}
	extLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	end := pos + extLen
	if end > len(body) {
		return "", errMalformedHello
	}

	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extDataLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extDataLen > end {
			return "", errMalformedHello
		}
		if extType == 0 {
			return parseServerNameExtension(body[pos : pos+extDataLen])
		}
		pos += extDataLen
	}
	if pos != end {
		return "", errMalformedHello
	}
	return "", nil
}

func parseServerNameExtension(data []byte) (string, error) {
	if len(data) < 2 {
		return "", errMalformedHello
	}
	listLen := int(binary.BigEndian.Uint16(data[:2]))
	if listLen == 0 || 2+listLen > len(data) {
		return "", errMalformedHello
	}
	end := 2 + listLen
	pos := 2
	for pos+3 <= end {
		nameType := data[pos]
		nameLen := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += 3
		if nameLen == 0 || pos+nameLen > end {
			return "", errMalformedHello
		}
		if nameType == 0 {
			return string(data[pos : pos+nameLen]), nil
		}
		pos += nameLen
	}
	if pos != end {
		return "", errMalformedHello
	}
	return "", nil
}
