package parser

import "errors"

func DecodeToken(data []byte) (string, error) {
	if len(data) == 0 {
		return "", errors.New("empty")
	}
	if data[0] == ':' {
		return "", errors.New("bad prefix")
	}
	return string(data), nil
}
