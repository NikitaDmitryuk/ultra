package main

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestXHTTPAdmissionH2CFullDuplex(t *testing.T) {
	received := make(chan error, 1)
	_, front, id, finished := h2cAdmissionFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			received <- fmt.Errorf("backend protocol: %s", r.Proto)
			return
		}
		prefix := make([]byte, 17)
		if _, err := io.ReadFull(r.Body, prefix); err != nil {
			received <- err
			return
		}
		_, _ = io.WriteString(w, "ready")
		w.(http.Flusher).Flush()
		tail := make([]byte, 4)
		_, err := io.ReadFull(r.Body, tail)
		if err == nil && string(tail) != "more" {
			err = fmt.Errorf("unexpected tail %q", tail)
		}
		received <- err
	}))
	conn := h2cPost(t, front, id, strings.ReplaceAll(uuid.NewString(), "-", ""))
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	buf := make([]byte, 5)
	if _, err := io.ReadFull(response.Body, buf); err != nil || string(buf) != "ready" {
		t.Fatalf("response: %q, %v", buf, err)
	}
	if _, err := io.WriteString(conn, "more"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-received:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("backend did not receive continuation")
	}
	_ = conn.Close()
	h2cWait(t, finished, "admission completion")
}

func TestXHTTPAdmissionH2CFrontendDuplex(t *testing.T) {
	received := make(chan error, 1)
	a, _, id, _ := h2cAdmissionFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix := make([]byte, 17)
		if _, err := io.ReadFull(r.Body, prefix); err != nil {
			received <- err
			return
		}
		_, _ = io.WriteString(w, "ready")
		w.(http.Flusher).Flush()
		tail := make([]byte, 4)
		_, err := io.ReadFull(r.Body, tail)
		if err == nil && string(tail) != "more" {
			err = fmt.Errorf("unexpected tail %q", tail)
		}
		received <- err
	}))
	front := httptest.NewUnstartedServer(a)
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	front.Config.Protocols = protocols
	front.Start()
	defer front.Close()
	transport := &http.Transport{Protocols: protocols}
	defer transport.CloseIdleConnections()
	reader, writer := io.Pipe()
	defer func() { _ = reader.Close() }()
	defer func() { _ = writer.Close() }()
	results := make(chan *http.Response, 1)
	errs := make(chan error, 1)
	go func() {
		response, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Post(
			front.URL+"/connect/"+strings.ReplaceAll(uuid.NewString(), "-", ""),
			"application/octet-stream",
			reader,
		)
		if err != nil {
			errs <- err
			return
		}
		results <- response
	}()
	if _, err := writer.Write(append([]byte{0}, id[:]...)); err != nil {
		t.Fatal(err)
	}
	var response *http.Response
	select {
	case response = <-results:
	case err := <-errs:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("response timeout")
	}
	defer func() { _ = response.Body.Close() }()
	if response.ProtoMajor != 2 {
		t.Fatalf("frontend protocol: %s", response.Proto)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(response.Body, buf); err != nil || string(buf) != "ready" {
		t.Fatalf("response: %q, %v", buf, err)
	}
	if _, err := writer.Write([]byte("more")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-received:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("backend continuation timeout")
	}
}
