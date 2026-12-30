package main

import "testing"

func TestCheckLoopbackAcceptsOnlyLocal(t *testing.T) {
	ok := []string{"127.0.0.1:7432", "localhost:7432", "[::1]:7432"}
	bad := []string{"0.0.0.0:7432", ":7432", "192.168.1.10:7432", "example.com:7432", "7432"}
	for _, a := range ok {
		if err := checkLoopback(a); err != nil {
			t.Errorf("checkLoopback(%q) = %v, want nil", a, err)
		}
	}
	for _, a := range bad {
		if err := checkLoopback(a); err == nil {
			t.Errorf("checkLoopback(%q) accepted a non-loopback address", a)
		}
	}
}
