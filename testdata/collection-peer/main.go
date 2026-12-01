// Command collection-peer serves synthetic CLI responses on an ephemeral loopback port.
package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

func main() {
	dir, fixtures := os.Args[1], os.Args[2]
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		log.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if c.User() == "fixture" && string(password) == "fixture" {
			return nil, nil
		}
		return nil, fmt.Errorf("unexpected test credential")
	}}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	entry := fmt.Sprintf("[127.0.0.1]:%d %s", port, ssh.MarshalAuthorizedKey(signer.PublicKey()))
	if err := os.WriteFile(filepath.Join(dir, "known_hosts"), []byte(entry), 0600); err != nil {
		log.Fatal(err)
	}
	replies := map[string]string{}
	if fixtures != "" {
		for _, name := range []string{"clients", "dot1x", "mac", "aps", "bss", "conflicts", "blocked", "config"} {
			body, err := os.ReadFile(filepath.Join(fixtures, name+".txt"))
			if err != nil {
				log.Fatal(err)
			}
			text := strings.TrimSpace(strings.ReplaceAll(string(body), "\r\n", "\n"))
			cmd, _, _ := strings.Cut(text, "\n")
			replies[cmd] = strings.ReplaceAll(text, "\n", "\r\n")
		}
	}
	fmt.Println(port)
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		counter, err := os.OpenFile(filepath.Join(dir, "connections"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			log.Fatal(err)
		}
		if _, err = counter.WriteString("1\n"); err != nil {
			log.Fatal(err)
		}
		counter.Close()
		go serve(conn, cfg, replies)
	}
}

func serve(conn net.Conn, cfg *ssh.ServerConfig, replies map[string]string) {
	defer conn.Close()
	client, channels, requests, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer client.Close()
	go ssh.DiscardRequests(requests)
	c, ok := <-channels
	if !ok {
		return
	}
	session, reqs, err := c.Accept()
	if err != nil {
		return
	}
	defer session.Close()
	for r := range reqs {
		r.Reply(true, nil)
		if r.Type == "shell" {
			break
		}
	}
	prompt := "SIM-LEAF#"
	if len(replies) > 0 {
		prompt = "<AC-1>"
	}
	fmt.Fprint(session, "\r\n"+prompt)
	scanner := bufio.NewScanner(session)
	for scanner.Scan() {
		cmd := strings.TrimSpace(scanner.Text())
		switch {
		case cmd == "exit" || cmd == "quit":
			return
		case replies[cmd] != "":
			body := replies[cmd]
			if !strings.HasSuffix(body, prompt) {
				body += "\r\n" + prompt
			}
			fmt.Fprint(session, body)
		case cmd == "show running-config":
			fmt.Fprintf(session, "%s\r\n!Command: show running-config\r\nversion 9.3(10) Bios:version 01\r\nhostname SIM-LEAF\r\nend\r\n%s", cmd, prompt)
		default:
			fmt.Fprintf(session, "%s\r\n%s", cmd, prompt)
		}
	}
}
