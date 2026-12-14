package jose

import (
	"bytes"
	"encoding/json"
	"io"
)

func rawKeys(data []byte) ([]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, ErrJwksFailed
	}
	var keys []json.RawMessage
	seen := make(map[string]bool)
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		if err != nil || !ok || seen[name] {
			return nil, ErrJwksFailed
		}
		seen[name] = true
		if name == "keys" {
			if token, err := d.Token(); err != nil || token != json.Delim('[') {
				return nil, ErrJwksFailed
			}
			for d.More() {
				if len(keys) == MaxKeys {
					return nil, ErrJwksFailed
				}
				var key json.RawMessage
				if err := d.Decode(&key); err != nil {
					return nil, ErrJwksFailed
				}
				keys = append(keys, key)
			}
			if token, err := d.Token(); err != nil || token != json.Delim(']') {
				return nil, ErrJwksFailed
			}
		} else {
			var ignored json.RawMessage
			if err := d.Decode(&ignored); err != nil {
				return nil, ErrJwksFailed
			}
		}
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') || !seen["keys"] {
		return nil, ErrJwksFailed
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrJwksFailed
	}
	return keys, nil
}
