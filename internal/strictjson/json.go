// Package strictjson parses security-sensitive JSON without ambiguous object members.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

var errInvalid = errors.New("invalid or ambiguous JSON")

// Object reads one UTF-8 object with unique member names at every nesting level.
func Object(data []byte) (map[string]any, error) {
	if !utf8.Valid(data) {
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
