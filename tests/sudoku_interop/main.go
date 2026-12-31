// This CI-only peer exercises the pinned upstream implementation. It is not
// linked into Aerion or distributed with the production core.
package main

import (
    "context"
    "errors"
    "encoding/binary"
    "flag"
    "fmt"
    "io"
    "net"
    "os"
    "strconv"
    "time"

    "github.com/SUDOKU-ASCII/sudoku/internal/config"
    "github.com/SUDOKU-ASCII/sudoku/internal/tunnel"
    "github.com/SUDOKU-ASCII/sudoku/pkg/obfs/sudoku"
    "github.com/SUDOKU-ASCII/sudoku/pkg/obfs/httpmask"
)

func main() {
    must(os.Setenv("SUDOKU_LOG_LEVEL", "error"))
    mode := flag.String("mode", "server", "server or client")
    addr := flag.String("addr", "127.0.0.1:0", "listen or connect address")
    target := flag.String("target", "", "TCP destination")
    key := flag.String("key", "interop-user-psk", "PSK")
    aead := flag.String("aead", "chacha20-poly1305", "AEAD")
    ascii := flag.String("ascii", "prefer_entropy", "appearance")
    custom := flag.String("custom", "", "custom layout")
    pure := flag.Bool("pure", false, "classic downlink")
    mask := flag.String("mask", "raw", "raw or ws")
    halfClose := flag.Bool("half-close", false, "close the TCP write side before reading the response")
    flag.Parse()
    if *mode != "server" && *mode != "client" { fmt.Fprintln(os.Stderr, "invalid -mode"); os.Exit(2) }
    if *mask != "raw" && *mask != "ws" { fmt.Fprintln(os.Stderr, "invalid -mask"); os.Exit(2) }
    if *mode == "client" && *target == "" { fmt.Fprintln(os.Stderr, "client requires -target"); os.Exit(2) }
    cfg := &config.Config{Key:*key, AEAD:*aead, ASCII:*ascii, PaddingMin:5, PaddingMax:15, EnablePureDownlink:*pure}
    cfg.HTTPMask.Disable = true
    table, err := sudoku.NewTableWithCustom(*key, *ascii, *custom)
    must(err)
    if *mode == "server" {
        maskServer := httpmask.NewTunnelServer(httpmask.TunnelServerOptions{Mode:"ws",AuthKey:*key,PathRoot:"edge"})
        listener, err := net.Listen("tcp", *addr)
        must(err)
        connSem := make(chan struct{}, 64)
        fmt.Println(listener.Addr())
        for {
            raw, err := listener.Accept()
            if err != nil {
                // audit24 L23: a transient accept error must
                // not panic the interop server.
                fmt.Fprintln(os.Stderr, "accept:", err)
                if errors.Is(err, net.ErrClosed) { return }
                time.Sleep(10 * time.Millisecond)
                continue
            }
            connSem <- struct{}{}
            go func() {
                defer func() { <-connSem }()
                defer raw.Close()
                if *mask == "ws" {
                    result, wrapped, err := maskServer.HandleConn(raw)
                    if err != nil { fmt.Fprintln(os.Stderr,err);return }
                    if result != httpmask.HandleStartTunnel { fmt.Fprintln(os.Stderr,"WS tunnel was rejected");return }
                    raw = wrapped
                }
                conn, _, err := tunnel.HandshakeAndUpgradeWithTablesMeta(raw, cfg, []*sudoku.Table{table})
                if err != nil { fmt.Fprintln(os.Stderr, err); return }
                defer conn.Close()
                if _, err = tunnel.ReadKIPMessage(conn); err != nil { fmt.Fprintln(os.Stderr, err); return }
                _, err = io.Copy(conn, conn)
                if err != nil { fmt.Fprintln(os.Stderr, err) }
            }()
        }
    }
    var raw net.Conn
    if *mask == "ws" {
        raw, err = httpmask.DialTunnel(context.Background(),*addr,httpmask.TunnelDialOptions{Mode:"ws",AuthKey:*key,PathRoot:"edge",Multiplex:"off"})
    } else {
        raw, err = net.DialTimeout("tcp", *addr, 10*time.Second)
    }
    must(err)
    defer raw.Close()
    must(raw.SetDeadline(time.Now().Add(15*time.Second)))
    conn, err := tunnel.ClientHandshakeWithUplinkMode(raw, cfg, table, nil, tunnel.ObfsUplinkPure, table.Hint(), true)
    must(err)
    defer conn.Close()
    host, port, err := net.SplitHostPort(*target)
    must(err)
    p, err := strconv.Atoi(port)
    must(err)
    if p < 1 || p > 65535 { fmt.Fprintln(os.Stderr, "target port out of range"); os.Exit(2) }
    // audit24 L23: IPv6 and domain targets too (SOCKS atyp).
    var address []byte
    if ip4 := net.ParseIP(host).To4(); ip4 != nil {
        address = append([]byte{1}, ip4...)
    } else if ip := net.ParseIP(host); ip != nil {
        address = append([]byte{4}, ip.To16()...)
    } else {
        if len(host) > 255 { panic("test destination host too long") }
        address = append([]byte{3, byte(len(host))}, host...)
    }
    address = binary.BigEndian.AppendUint16(address, uint16(p))
    must(tunnel.WriteKIPMessage(conn, tunnel.KIPTypeOpenTCP, address))
    payload, err := io.ReadAll(os.Stdin)
    must(err)
    _, err = conn.Write(payload)
    must(err)
    if *halfClose {
        writer, ok := raw.(interface{ CloseWrite() error })
        if !ok { panic("test transport does not support half-close") }
        must(writer.CloseWrite())
    }
    response := make([]byte,len(payload))
    _, err = io.ReadFull(conn,response)
    must(err)
    _, err = os.Stdout.Write(response)
    must(err)
}

func must(err error) { if err != nil { panic(err) } }
