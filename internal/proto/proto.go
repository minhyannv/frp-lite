package proto

import (
	"encoding/binary"
	"errors"
	"io"
	"strings"
)

const (
	MaxLineBytes     = 1024
	MaxRegisterBytes = 1 << 20
	MaxPacketBytes   = 65535
	OKLine           = "OK"
	PingLine         = "PING"
	TokenPrefix      = "TOKEN "
	ControlPrefix    = "CONTROL "
	RegisterPrefix   = "REGISTER "
	ConnectPrefix    = "CONNECT "
	ErrPrefix        = "ERR "
)

var (
	ErrLineTooLong    = errors.New("proto: line too long")
	ErrMalformed      = errors.New("proto: malformed line")
	ErrPacketTooLarge = errors.New("proto: packet too large")
)

func WriteLine(w io.Writer, line string) error {
	return WriteLineLimited(w, line, MaxLineBytes)
}

func WriteLineLimited(w io.Writer, line string, limit int) error {
	if strings.ContainsAny(line, "\r\n") {
		return ErrMalformed
	}
	if len(line)+1 > limit {
		return ErrLineTooLong
	}
	_, err := io.WriteString(w, line+"\n")
	return err
}

func ReadLine(r io.Reader) (string, error) {
	return ReadLineLimited(r, MaxLineBytes)
}

func ReadLineLimited(r io.Reader, limit int) (string, error) {
	var buf []byte
	var b [1]byte
	for {
		n, err := r.Read(b[:])
		if n == 1 {
			if b[0] == '\n' {
				return strings.TrimSuffix(string(buf), "\r"), nil
			}
			buf = append(buf, b[0])
			if len(buf)+1 > limit {
				return "", ErrLineTooLong
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(buf) == 0 {
					return "", io.EOF
				}
				return "", io.ErrUnexpectedEOF
			}
			return "", err
		}
	}
}

func FormatToken(token string) string {
	return TokenPrefix + token
}

func FormatControl(token string) string {
	return ControlPrefix + token
}

func FormatRegister(payload []byte) string {
	return RegisterPrefix + string(payload)
}

func FormatConnect(network, target string) string {
	return ConnectPrefix + network + " " + target
}

func FormatErr(reason string) string {
	return ErrPrefix + reason
}

func ParseToken(line string) (string, bool) {
	return parseCredential(line, TokenPrefix)
}

func ParseControl(line string) (string, bool) {
	return parseCredential(line, ControlPrefix)
}

func parseCredential(line, prefix string) (string, bool) {
	if !strings.HasPrefix(line, prefix) {
		return "", false
	}
	value := strings.TrimPrefix(line, prefix)
	if value == "" || strings.ContainsAny(value, " \t\r\n") {
		return "", false
	}
	return value, true
}

func ParseRegister(line string) ([]byte, bool) {
	if !strings.HasPrefix(line, RegisterPrefix) {
		return nil, false
	}
	payload := strings.TrimPrefix(line, RegisterPrefix)
	if payload == "" || strings.ContainsAny(payload, "\r\n") {
		return nil, false
	}
	return []byte(payload), true
}

func ParseConnect(line string) (network, target string, ok bool) {
	if !strings.HasPrefix(line, ConnectPrefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(line, ConnectPrefix)
	network, target, found := strings.Cut(rest, " ")
	if !found {
		return "", "", false
	}
	if network != "tcp" && network != "udp" {
		return "", "", false
	}
	if target == "" || strings.ContainsAny(target, " \t\r\n") {
		return "", "", false
	}
	return network, target, true
}

func ParseErr(line string) (string, bool) {
	if !strings.HasPrefix(line, ErrPrefix) {
		return "", false
	}
	return strings.TrimPrefix(line, ErrPrefix), true
}

func WritePacket(w io.Writer, payload []byte) error {
	if len(payload) > MaxPacketBytes {
		return ErrPacketTooLarge
	}
	buf := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(buf[:2], uint16(len(payload)))
	copy(buf[2:], payload)
	_, err := w.Write(buf)
	return err
}

func ReadPacket(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 {
		return []byte{}, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
