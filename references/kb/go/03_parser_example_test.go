package parser_test

import "testing"

func FuzzParseHeader(f *testing.F) {
	f.Add([]byte("VER1:ok"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 4096 {
			return
		}
		res, err := ParseHeader(data)
		if err != nil {
			return
		}
		if res.Version < 0 {
			t.Fatalf("negative version for %q", data)
		}
	})
}
