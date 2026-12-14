package netutil

import (
	"net/http"
	"testing"
	"time"
)

func TestRegistryBounds(t *testing.T) {
	for _, s := range []string{"127.0.0.1:43", "10.0.0.1:443", "[::1]:443", "169.254.169.254:80", "100.64.1.1:43"} {
		if PublicControl("", s, nil) == nil {
			t.Fatal(s)
		}
	}
	if PublicControl("", "1.1.1.1:443", nil) != nil || Network(WithIPv4(t.Context())) != "tcp4" {
		t.Fatal("public")
	}
	c := RegistryClient(time.Second)
	for _, s := range []string{"http://example.test", "https://example.test:8090", "https://user@example.test"} {
		r, _ := http.NewRequest("GET", s, nil)
		if c.CheckRedirect(r, nil) == nil {
			t.Fatal(s)
		}
	}
}
