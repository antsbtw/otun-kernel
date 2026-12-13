package anytls

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	anytls "github.com/anytls/sing-anytls"
)

// issue #24:验证发往服务端的首个 settings 帧里 client= 的值。
// 用 net.Pipe 代替 TLS 连接,收集客户端写出的全部字节后按行查找。

func captureFirstBytes(t *testing.T, metadata string, rewrite bool) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var (
		mu       sync.Mutex
		captured bytes.Buffer
	)
	client, err := anytls.NewClient(ctx, anytls.ClientConfig{
		Password: "pw",
		DialOut: func(context.Context) (net.Conn, error) {
			local, remote := net.Pipe()
			go func() {
				buffer := make([]byte, 4096)
				for {
					n, readErr := remote.Read(buffer)
					mu.Lock()
					captured.Write(buffer[:n])
					mu.Unlock()
					if readErr != nil {
						return
					}
				}
			}()
			t.Cleanup(func() { _ = remote.Close() })
			return local, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })

	h := &Outbound{client: client, clientMetadata: metadata, sessionClient: sessionClientOf(client)}
	destination := M.ParseSocksaddrHostPort("example.com", 443)
	var conn net.Conn
	if rewrite {
		conn, err = h.createProxy(ctx, destination)
	} else {
		conn, err = client.CreateProxy(ctx, destination)
	}
	if err != nil && err != io.ErrClosedPipe {
		t.Fatal(err)
	}
	if conn != nil {
		t.Cleanup(func() { _ = conn.Close() })
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := bytes.Contains(captured.Bytes(), []byte("client="))
		mu.Unlock()
		if done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	return append([]byte(nil), captured.Bytes()...)
}

func clientLine(t *testing.T, data []byte) string {
	t.Helper()
	index := bytes.Index(data, []byte("client="))
	if index < 0 {
		t.Fatalf("no client= in settings frame: %q", data)
	}
	line := data[index:]
	if end := bytes.IndexByte(line, '\n'); end >= 0 {
		line = line[:end]
	}
	return string(line)
}

func TestAnyTLSClientMetadataBaseline(t *testing.T) {
	// 对照组:不改写时 sing-anytls 会发出自己的名字。若此断言失败,说明依赖行为变了,需重新评估本改动。
	line := clientLine(t, captureFirstBytes(t, "", false))
	if line == "client=" {
		t.Fatalf("baseline: expected sing-anytls to send its name, got empty")
	}
	t.Logf("baseline: %s", line)
}

func TestAnyTLSClientMetadataDefaultEmpty(t *testing.T) {
	data := captureFirstBytes(t, "", true)
	if line := clientLine(t, data); line != "client=" {
		t.Fatalf("default: got %q, want empty client=", line)
	}
	if bytes.Contains(data, []byte("sing-anytls")) {
		t.Fatalf("default: sing-anytls name still on the wire: %q", data)
	}
}

func TestAnyTLSClientMetadataCustom(t *testing.T) {
	if line := clientLine(t, captureFirstBytes(t, "custom/1.0", true)); line != "client=custom/1.0" {
		t.Fatalf("custom: got %q", line)
	}
}
