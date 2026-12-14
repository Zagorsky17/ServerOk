package ui

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

var statusMu sync.Mutex
var lastStatus time.Time

func Statusf(format string, a ...any) {
	if !stdoutTTY {
		return
	}
	statusMu.Lock()
	defer statusMu.Unlock()
	if time.Since(lastStatus) < 250*time.Millisecond {
		return
	}
	lastStatus = time.Now()
	s := prefix(symbols(Clean(fmt.Sprintf(format, a...))), Width-2)
	write("\r" + Dim(" "+s) + strings.Repeat(" ", Width-visibleLen(s)-2))
}
func ClearStatus() {
	statusMu.Lock()
	defer statusMu.Unlock()
	if !lastStatus.IsZero() {
		write("\r" + strings.Repeat(" ", Width-1) + "\r")
		lastStatus = time.Time{}
	}
}
