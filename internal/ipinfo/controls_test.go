package ipinfo

import (
	"context"
	"net"
	"testing"
)

func TestZoneControls(t *testing.T) {
	for _, c := range []struct{ control, negative, answer, want string }{
		{"127.0.0.2", "", "", "clean"}, {"127.0.0.2", "", "127.0.0.3", "listed"},
		{"", "", "", "unavailable"}, {"127.0.0.2", "127.0.0.2", "", "unavailable"},
		{"127.0.0.2", "", "127.255.255.254", "unavailable"}, {"127.0.0.2", "", "192.0.2.3", "unavailable"},
	} {
		e := checkZone(t.Context(), "x", "test", func(_ context.Context, _, host string) ([]net.IP, error) {
			s := map[string]string{"2.0.0.127.test.": c.control, "1.0.0.127.test.": c.negative, "x.test.": c.answer}[host]
			if s == "" {
				return nil, &net.DNSError{IsNotFound: true}
			}
			return []net.IP{net.ParseIP(s)}, nil
		})
		if e.Status != c.want {
			t.Fatal(c, e)
		}
	}
}
