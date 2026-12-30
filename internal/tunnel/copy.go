package tunnel

import (
	"io"
	"net"
	"sync"
)

func copyBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyOneWay(b, a)
	}()
	go func() {
		defer wg.Done()
		copyOneWay(a, b)
	}()
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

// copyBidirectionalWithSrc 与 copyBidirectional 相同，但 a 方向的读源是
// aSrc 而非 a 本身。aSrc 通常是包装了 a 的 bufio.Reader，可能持有预读
// 数据；转发必须消费它，否则数据会丢。
func copyBidirectionalWithSrc(a net.Conn, aSrc io.Reader, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyOneWay(b, aSrc)
	}()
	go func() {
		defer wg.Done()
		copyOneWay(a, b)
	}()
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

func copyOneWay(dst net.Conn, src io.Reader) {
	_, _ = io.Copy(dst, src)
	closeWrite(dst)
}

func closeWrite(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = conn.Close()
}
