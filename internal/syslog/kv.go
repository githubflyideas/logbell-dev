package syslog

// findKV finds every key=value and key="value with spaces" in s. The result equals the regexp
//
//	([A-Za-z_][\w.-]{0,63})=("(?:[^"\\]|\\.)*"|[^\s,;)]*)
//
// FindAllStringSubmatch exactly ([whole, key, value], compared entry by entry in tests), but scans once.
// The regexp tries up to 64 characters ahead of every position looking for "=": a 4 KB line without one took over 4 ms,
// only a couple of hundred lines a second, so a burst of long logs stalled the whole pipeline.
func findKV(s string) [][]string {
	var out [][]string
	from := 0 // end of the previous match; matches do not overlap
	for j := 0; j < len(s); j++ {
		if s[j] != '=' {
			continue
		}
		// key: the run of [\w.-] before "=", at most 64 characters, starting with a letter or underscore; take the leftmost valid start
		lo := j
		for lo > from && j-lo < 64 && kvKeyByte(s[lo-1]) {
			lo--
		}
		start := -1
		for i := lo; i < j; i++ {
			if c := s[i]; c == '_' || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') {
				start = i
				break
			}
		}
		if start < 0 {
			continue
		}
		end := kvValueEnd(s, j+1)
		out = append(out, []string{s[start:end], s[start:j], s[j+1 : end]})
		from = end
		if end > j {
			j = end - 1
		}
	}
	return out
}

func kvKeyByte(c byte) bool {
	return c == '_' || c == '.' || c == '-' || ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

// kvValueEnd returns where the value ends: at the closing quote for a quoted value that has one (\ escapes the next character except a newline),
// otherwise at the first whitespace, comma, semicolon or closing parenthesis.
func kvValueEnd(s string, i int) int {
	if i < len(s) && s[i] == '"' {
		for k := i + 1; k < len(s); k++ {
			switch s[k] {
			case '"':
				return k + 1
			case '\\':
				if k+1 < len(s) && s[k+1] != '\n' {
					k++
					continue
				}
				k = len(s) // nothing to escape after the backslash: not a quoted value
			}
		}
	}
	k := i
	for k < len(s) {
		switch s[k] {
		case ' ', '\t', '\n', '\f', '\r', ',', ';', ')':
			return k
		}
		k++
	}
	return k
}
