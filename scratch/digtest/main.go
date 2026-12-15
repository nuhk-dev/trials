package main

import (
	"crypto/md5"
	"fmt"
)

func m(s string) string { return fmt.Sprintf("%x", md5.Sum([]byte(s))) }

func main() {
	ha1 := m("Mufasa:realm@host.com:Circle Of Life")
	ha2 := m("GET:/dir/index.html")
	fmt.Println("noqop:", m(ha1+":dcd98b7102dd2f0e8b11d0f600bfb0c093:"+ha2), "want 6629fae49393a05397450978507c4f1f")
	fmt.Println("qop:  ", m(ha1+":0a4f113b:00000001:0a4f113b:auth:"+ha2), "want 2ae36c4177dabb4b6f543c08bc8dd4f9")
}
