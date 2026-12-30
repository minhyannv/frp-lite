package proto

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestLineRoundTrip(t *testing.T) {
	lines := []string{
		FormatToken("abc"),
		FormatControl("abc"),
		FormatRegister([]byte(`{"tcp":[]}`)),
		FormatConnect("tcp", "127.0.0.1:22"),
		FormatConnect("udp", "127.0.0.1:53"),
		PingLine,
		OKLine,
		FormatErr("unauthorized"),
	}
	var buf bytes.Buffer
	for _, line := range lines {
		if err := WriteLine(&buf, line); err != nil {
			t.Fatalf("WriteLine(%q): %v", line, err)
		}
	}
	for _, want := range lines {
		got, err := ReadLine(&buf)
		if err != nil {
			t.Fatalf("ReadLine: %v", err)
		}
		if got != want {
			t.Fatalf("ReadLine = %q, want %q", got, want)
		}
	}
	if _, err := ReadLine(&buf); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
}

func TestLineLengthLimit(t *testing.T) {
	maxContent := strings.Repeat("a", MaxLineBytes-1)
	if err := WriteLine(io.Discard, maxContent); err != nil {
		t.Fatalf("max length should pass: %v", err)
	}
	if err := WriteLine(io.Discard, maxContent+"a"); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("expected ErrLineTooLong, got %v", err)
	}

	if got, err := ReadLine(strings.NewReader(maxContent + "\n")); err != nil || got != maxContent {
		t.Fatalf("max length read: got len=%d err=%v", len(got), err)
	}
	if _, err := ReadLine(strings.NewReader(maxContent + "a\n")); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("expected ErrLineTooLong, got %v", err)
	}

	big := strings.Repeat("b", MaxRegisterBytes-1)
	if err := WriteLineLimited(io.Discard, big, MaxRegisterBytes); err != nil {
		t.Fatalf("register max length should pass: %v", err)
	}
	if err := WriteLineLimited(io.Discard, big+"b", MaxRegisterBytes); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("expected ErrLineTooLong for register, got %v", err)
	}
	if got, err := ReadLineLimited(strings.NewReader(big+"\n"), MaxRegisterBytes); err != nil || got != big {
		t.Fatalf("register max read: got len=%d err=%v", len(got), err)
	}
}

func TestWriteLineRejectsNewlines(t *testing.T) {
	for _, line := range []string{"a\nb", "a\rb"} {
		if err := WriteLine(io.Discard, line); !errors.Is(err, ErrMalformed) {
			t.Fatalf("WriteLine(%q) = %v, want ErrMalformed", line, err)
		}
	}
}

func TestReadLineEOF(t *testing.T) {
	if _, err := ReadLine(strings.NewReader("")); !errors.Is(err, io.EOF) {
		t.Fatalf("empty: got %v, want io.EOF", err)
	}
	if _, err := ReadLine(strings.NewReader("abc")); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("partial: got %v, want io.ErrUnexpectedEOF", err)
	}
	if got, err := ReadLine(strings.NewReader("abc\r\n")); err != nil || got != "abc" {
		t.Fatalf("crlf: got %q err=%v", got, err)
	}
	if got, err := ReadLine(strings.NewReader("\n")); err != nil || got != "" {
		t.Fatalf("empty line: got %q err=%v", got, err)
	}
}

func TestReadLineDoesNotOverRead(t *testing.T) {
	r := strings.NewReader("OK\nNEXT")
	line, err := ReadLine(r)
	if err != nil || line != "OK" {
		t.Fatalf("ReadLine = %q, %v", line, err)
	}
	rest, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(rest) != "NEXT" {
		t.Fatalf("remaining = %q, want NEXT", rest)
	}
}

func TestParseToken(t *testing.T) {
	if token, ok := ParseToken(FormatToken("abc")); !ok || token != "abc" {
		t.Fatalf("ParseToken valid = %q, %v", token, ok)
	}
	for _, line := range []string{"TOKEN ", "TOKEN", "TOKEN a b", "TOKEN a\tb", "CONNECT tcp x", "CONTROL abc"} {
		if _, ok := ParseToken(line); ok {
			t.Errorf("ParseToken(%q) should fail", line)
		}
	}
	if token, ok := ParseControl(FormatControl("abc")); !ok || token != "abc" {
		t.Fatalf("ParseControl valid = %q, %v", token, ok)
	}
	for _, line := range []string{"CONTROL ", "CONTROL", "CONTROL a b", "TOKEN abc"} {
		if _, ok := ParseControl(line); ok {
			t.Errorf("ParseControl(%q) should fail", line)
		}
	}
}

func TestParseRegister(t *testing.T) {
	payload, ok := ParseRegister(FormatRegister([]byte(`{"tcp":[]}`)))
	if !ok || string(payload) != `{"tcp":[]}` {
		t.Fatalf("ParseRegister = %q, %v", payload, ok)
	}
	for _, line := range []string{"REGISTER ", "REGISTER", "TOKEN x", "REGISTER a\nb"} {
		if _, ok := ParseRegister(line); ok {
			t.Errorf("ParseRegister(%q) should fail", line)
		}
	}
}

func TestParseConnect(t *testing.T) {
	network, target, ok := ParseConnect(FormatConnect("tcp", "127.0.0.1:22"))
	if !ok || network != "tcp" || target != "127.0.0.1:22" {
		t.Fatalf("ParseConnect tcp = %q %q %v", network, target, ok)
	}
	network, target, ok = ParseConnect(FormatConnect("udp", "127.0.0.1:53"))
	if !ok || network != "udp" || target != "127.0.0.1:53" {
		t.Fatalf("ParseConnect udp = %q %q %v", network, target, ok)
	}
	for _, line := range []string{
		"CONNECT tcp ", "CONNECT tcp", "CONNECT http 127.0.0.1:22",
		"CONNECT tcp a b", "CONNECT tcp a\tb", "CONNECT  tcp 127.0.0.1:22",
	} {
		if _, _, ok := ParseConnect(line); ok {
			t.Errorf("ParseConnect(%q) should fail", line)
		}
	}
}

func TestParseErr(t *testing.T) {
	if reason, ok := ParseErr(FormatErr("unauthorized")); !ok || reason != "unauthorized" {
		t.Fatalf("ParseErr = %q, %v", reason, ok)
	}
	if _, ok := ParseErr("OK"); ok {
		t.Fatalf("ParseErr should reject OK")
	}
}

func TestPacketRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	payloads := [][]byte{[]byte("hello"), {}, bytes.Repeat([]byte("x"), MaxPacketBytes)}
	for _, want := range payloads {
		if err := WritePacket(&buf, want); err != nil {
			t.Fatalf("WritePacket(len=%d): %v", len(want), err)
		}
	}
	for _, want := range payloads {
		got, err := ReadPacket(&buf)
		if err != nil {
			t.Fatalf("ReadPacket: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("packet mismatch: got len=%d want len=%d", len(got), len(want))
		}
	}
	if _, err := ReadPacket(&buf); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
	if err := WritePacket(io.Discard, make([]byte, MaxPacketBytes+1)); !errors.Is(err, ErrPacketTooLarge) {
		t.Fatalf("expected ErrPacketTooLarge, got %v", err)
	}
	if _, err := ReadPacket(strings.NewReader("\x00\x05abc")); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated packet = %v, want ErrUnexpectedEOF", err)
	}
}
