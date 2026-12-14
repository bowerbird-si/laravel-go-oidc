// Package strictjson parses security-sensitive JSON without ambiguous object members.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"unicode/utf8"
)

var errInvalid = errors.New("invalid or ambiguous JSON")

// Object reads one UTF-8 object with unique member names at every nesting level.
func Object(data []byte) (map[string]any, error) {
	if !utf8.Valid(data) || !validUnicodeEscapes(data) {
		return nil, errInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	value, err := read(d, 1)
	object, ok := value.(map[string]any)
	if err != nil || !ok {
		return nil, errInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errInvalid
	}
	return object, nil
}

// encoding/json replaces unpaired surrogate escapes with U+FFFD. Check the
// original strings so that an escaped surrogate cannot alias a different value.
func validUnicodeEscapes(data []byte) bool {
	inString := false
	for i := 0; i < len(data); i++ {
		switch {
		case data[i] == '"':
			inString = !inString
		case inString && data[i] == '\\':
			i++
			if i >= len(data) {
				return false
			}
			if data[i] != 'u' {
				continue
			}
			code, ok := hexCodeUnit(data[i+1:])
			if !ok || (code >= 0xDC00 && code <= 0xDFFF) {
				return false
			}
			i += 4
			if code >= 0xD800 && code <= 0xDBFF {
				if len(data)-i < 7 || data[i+1] != '\\' || data[i+2] != 'u' {
					return false
				}
				low, ok := hexCodeUnit(data[i+3:])
				if !ok || low < 0xDC00 || low > 0xDFFF {
					return false
				}
				i += 6
			}
		}
	}
	return true
}

func hexCodeUnit(data []byte) (uint64, bool) {
	if len(data) < 4 {
		return 0, false
	}
	code, err := strconv.ParseUint(string(data[:4]), 16, 16)
	return code, err == nil
}

func read(d *json.Decoder, depth int) (any, error) {
	token, err := d.Token()
	if err != nil {
		return nil, err
	}
	if depth > 64 {
		return nil, errInvalid
	}
	switch token {
	case json.Delim('{'):
		result := make(map[string]any)
		for d.More() {
			key, err := d.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return nil, errInvalid
			}
			if _, duplicate := result[name]; duplicate {
				return nil, errInvalid
			}
			value, err := read(d, depth+1)
			if err != nil {
				return nil, err
			}
			result[name] = value
		}
		return result, closeValue(d, '}')
	case json.Delim('['):
		result := []any{}
		for d.More() {
			value, err := read(d, depth+1)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		}
		return result, closeValue(d, ']')
	default:
		return token, nil
	}
}

func closeValue(d *json.Decoder, want json.Delim) error {
	token, err := d.Token()
	if err != nil || token != want {
		return errInvalid
	}
	return nil
}
