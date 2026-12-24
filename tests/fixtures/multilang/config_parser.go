package parser

import (
	"errors"
	"strconv"
	"strings"
)

// KVEntry represents a parsed key/value directive with optional integer weight.
type KVEntry struct {
	Key    string
	Value  string
	Weight int
}

// ParseConfigLines parses strict semicolon-delimited config records.
func ParseConfigLines(data []byte) ([]KVEntry, error) {
	if len(data) > 65536 {
		return nil, errors.New("input exceeds maximum config size")
	}
	lines := strings.Split(string(data), "\n")
	out := make([]KVEntry, 0, len(lines))
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" {
			return nil, errors.New("malformed key=value line")
		}
		key := strings.TrimSpace(parts[0])
		valPart := parts[1]
		weight := 1
		if idx := strings.IndexByte(valPart, ';'); idx >= 0 {
			w, err := strconv.Atoi(strings.TrimSpace(valPart[idx+1:]))
			if err != nil || w < 0 {
				return nil, errors.New("invalid weight")
			}
			weight = w
			valPart = valPart[:idx]
		}
		out = append(out, KVEntry{Key: key, Value: strings.TrimSpace(valPart), Weight: weight})
	}
	return out, nil
}
