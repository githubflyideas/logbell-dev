package syslog

import (
	"bytes"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
)

// Decode converts raw bytes to a UTF-8 string: valid UTF-8 is returned as-is; otherwise it decodes as GB18030 (compatible with GBK and GB2312),
// an encoding common in Chinese logs from domestic devices. Undecodable bytes become the replacement character; the whole log is never dropped.
func Decode(b []byte) string {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")) // UTF-8 BOM
	if utf8.Valid(b) {
		return string(b)
	}
	if out, err := simplifiedchinese.GB18030.NewDecoder().Bytes(b); err == nil && utf8.Valid(out) {
		return string(out)
	}
	return string(bytes.ToValidUTF8(b, []byte("�")))
}
