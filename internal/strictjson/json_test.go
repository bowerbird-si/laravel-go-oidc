package strictjson

import "testing"

func TestObjectRejectsUnpairedSurrogates(t *testing.T) {
	for _, body := range []string{
		"{\"s\":\"\\uD800\"}",
		"{\"s\":\"\\uDC00\"}",
		"{\"s\":\"\\uD800\\uD800\"}",
		"{\"s\":\"\\uD800X\\uDC00\"}",
		"{\"s\":\"\\uD800\\\\uDC00\"}",
		"{\"nested\":{\"\\uDFFF\":true}}",
	} {
		if _, err := Object([]byte(body)); err == nil {
			t.Errorf("accepted unpaired surrogate in %s", body)
		}
	}
	got, err := Object([]byte("{\"\\uD83D\\uDE00\":\"\\uD83D\\uDE00\",\"literal\":\"\\\\uD800\"}"))
	if err != nil || got["😀"] != "😀" || got["literal"] != "\\uD800" {
		t.Fatalf("valid unicode escapes = %#v, %v", got, err)
	}
}
