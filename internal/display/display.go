// Package display makes text that bks did not write itself (entry fields,
// recipient labels, file names, gpg messages) safe to print on a terminal.
// A synced or imported vault, or a file planted in the sync folder, could
// otherwise carry escape sequences that the terminal obeys: rewrite the
// screen, set the window title, or write the clipboard (OSC 52).
// Control characters, escape sequences and invisible direction overrides
// are shown as visible placeholders instead.
package display

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Line returns s for one line of output: newlines are shown as ^J, tabs
// become a space, and every other control character is made visible.
func Line(s string) string { return clean(s, false) }

// Text returns s keeping its newlines (messages, notes); every other
// control character is made visible and tabs become a space.
func Text(s string) string { return clean(s, true) }

func clean(s string, keepNewlines bool) string {
	if safe(s, keepNewlines) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s { // invalid UTF-8 comes out as U+FFFD
		switch {
		case r == '\n' && keepNewlines:
			b.WriteByte('\n')
		case r == '\t':
			b.WriteByte(' ')
		case r < 0x20:
			b.WriteByte('^')
			b.WriteByte(byte(r) + '@') // ESC is ^[, as terminals show it
		case r == 0x7f:
			b.WriteString("^?")
		case hidden(r):
			fmt.Fprintf(&b, "<U+%04X>", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func safe(s string, keepNewlines bool) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if (r < 0x20 && !(r == '\n' && keepNewlines)) || r == 0x7f || hidden(r) {
			return false
		}
	}
	return true
}

// hidden reports the characters a terminal acts on or that reorder or
// break text invisibly: C1 controls (0x9b is a one-byte CSI), line and
// paragraph separators, and bidirectional overrides, embeddings, isolates
// and marks.
func hidden(r rune) bool {
	switch {
	case r >= 0x80 && r <= 0x9f:
		return true
	case r == 0x061c, r == 0x200e, r == 0x200f, r == 0x2028, r == 0x2029:
		return true
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}
