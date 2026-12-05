package main

import (
	"net"
	"testing"
)

func TestSandboxLoopbackHTTPAndVerifiedTLS(t *testing.T) {
	if err := verifyLoopback("127.0.0.1:0", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
}

func TestUnavailableLoopbackEndpointCannotPass(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := verifyLoopback(listener.Addr().String(), "127.0.0.1:0"); err == nil {
		t.Fatal("occupied HTTP endpoint was accepted")
	}
}
