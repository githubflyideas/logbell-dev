package syslog

import (
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"
)

func TestDecode(t *testing.T) {
	gbk, _ := simplifiedchinese.GBK.NewEncoder().String("<188>Dec  4 10:00:00 RG-S6000 %LINK-3-UPDOWN: \u63a5\u53e3 Gi0/1 \u72b6\u6001\u53d8\u4e3a down")
	if got := Decode([]byte(gbk)); got != "<188>Dec  4 10:00:00 RG-S6000 %LINK-3-UPDOWN: \u63a5\u53e3 Gi0/1 \u72b6\u6001\u53d8\u4e3a down" {
		t.Errorf("GBK decode error: %q", got)
	}
	if got := Decode([]byte("\u4e2d\u6587 UTF-8")); got != "\u4e2d\u6587 UTF-8" {
		t.Errorf("UTF-8 must not change: %q", got)
	}
	if got := Decode([]byte("\xef\xbb\xbfabc")); got != "abc" {
		t.Errorf("BOM must be stripped: %q", got)
	}
}
