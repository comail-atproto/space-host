package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func containsCredentials(environment []byte) bool {
	for _, item := range bytes.Split(environment, []byte{0}) {
		for _, prefix := range []string{"ACTIONS_", "GITHUB_", "GH_"} {
			if bytes.HasPrefix(item, []byte(prefix)) {
				return true
			}
		}
	}
	return false
}

func verifyLoopback(httpAddress, tlsAddress string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		return err
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	trust := x509.NewCertPool()
	trust.AddCert(ca)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS12},
	}}
	defer client.CloseIdleConnections()
	for index, address := range []string{httpAddress, tlsAddress} {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			return err
		}
		scheme := "http"
		if index == 1 {
			scheme = "https"
			listener = tls.NewListener(listener, &tls.Config{
				Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12,
			})
		}
		server := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "namespace-loopback-ok")
		})}
		done := make(chan struct{})
		go func() { defer close(done); _ = server.Serve(listener) }()
		response, requestErr := client.Get(scheme + "://" + listener.Addr().String() + "/health")
		var body []byte
		if requestErr == nil {
			body, requestErr = io.ReadAll(io.LimitReader(response.Body, 64))
			_ = response.Body.Close()
		}
		_ = server.Close()
		<-done
		if requestErr != nil {
			return requestErr
		}
		if response.StatusCode != http.StatusOK || string(body) != "namespace-loopback-ok" {
			return fmt.Errorf("loopback %s response differs", scheme)
		}
	}
	return nil
}

func verifyBoundary(blocked []string) error {
	for _, source := range []string{"/sources/host", "/sources/inbox"} {
		if info, err := os.Stat(source); err != nil || !info.IsDir() {
			return fmt.Errorf("authorized source mount is unavailable")
		}
	}
	if containsCredentials([]byte(strings.Join(os.Environ(), "\x00"))) {
		return fmt.Errorf("runner environment is visible")
	}
	processes, err := os.ReadDir("/proc")
	if err != nil || len(processes) >= 100 {
		return fmt.Errorf("isolated process namespace is unavailable")
	}
	for _, process := range processes {
		if _, err := strconv.Atoi(process.Name()); err == nil {
			environment, err := os.ReadFile(filepath.Join("/proc", process.Name(), "environ"))
			if err != nil || containsCredentials(environment) {
				return fmt.Errorf("namespace process environment is not isolated")
			}
		}
	}
	for _, path := range append(blocked, "/var/run/docker.sock", "/run/user") {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			return fmt.Errorf("outer runner path is visible")
		}
	}
	connection, err := net.DialTimeout("tcp", "1.1.1.1:443", time.Second)
	if err == nil {
		_ = connection.Close()
		return fmt.Errorf("outer network is reachable")
	}
	return verifyLoopback("127.0.0.1:80", "127.0.0.1:443")
}

func main() {
	if err := verifyBoundary(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "namespace isolation or loopback HTTP/TLS probe failed")
		os.Exit(1)
	}
	fmt.Println("filesystem, process environment, socket and outer-network isolation; loopback HTTP and verified TLS PASS")
}
