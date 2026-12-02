package display

import "testing"

func TestLine(t *testing.T) {
	for in, want := range map[string]string{
		"GitLab (work)":                 "GitLab (work)",
		"Petraitė 🔑":                    "Petraitė 🔑",
		"a\tb":                          "a b",
		"two\nlines":                    "two^Jlines",
		"\x1b]0;title\a\x1b[2J":         "^[]0;title^G^[[2J",
		"\x1b]52;c;cHduZWQ=\x1b\\":      "^[]52;c;cHduZWQ=^[\\",
		"del\x7f":                       "del^?",
		"c1 \u009b31m":                  "c1 <U+009B>31m",
		"raw \x9b byte":                 "raw \ufffd byte",
		"evil\u202egpj.exe":             "evil<U+202E>gpj.exe",
		"iso\u2066x\u2069 sep\u2028end": "iso<U+2066>x<U+2069> sep<U+2028>end",
		"cr\rover":                      "cr^Mover",
	} {
		if got := Line(in); got != want {
			t.Errorf("Line(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestText(t *testing.T) {
	in := "first line\nsecond \x1b[8mhidden\x1b[0m\n"
	want := "first line\nsecond ^[[8mhidden^[[0m\n"
	if got := Text(in); got != want {
		t.Errorf("Text(%q) = %q, want %q", in, got, want)
	}
	if got := Text("plain\nmessage"); got != "plain\nmessage" {
		t.Errorf("Text changed plain text: %q", got)
	}
}
