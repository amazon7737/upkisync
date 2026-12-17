package upkisync

import (
	"bytes"
	"strings"
	"testing"
)

func bytesReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }

func TestValidateFilename(t *testing.T) {
	testCases := []struct {
		name  string
		valid bool
	}{
		{name: "20261202-0-default.filter", valid: true},
		{name: "20261202-1-default.filter.delta", valid: true},
		{name: "a", valid: true},
		{name: strings.Repeat("a", 32), valid: true},
		{name: ""},
		{name: strings.Repeat("a", 33)},
		{name: "."},
		{name: ".."},
		{name: ".hidden"},
		{name: "-a"},
		{name: "a..b"},
		{name: "a/b"},
		{name: "../index.bin"},
		{name: "a b"},
	}

	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			err := validateFilename(test.name)
			if test.valid && err != nil {
				t.Errorf("unexpected error: %v", err)
			}

			if !test.valid && err == nil {
				t.Error("expected an error")
			}
		})
	}
}

func TestParseManifest(t *testing.T) {
	const hash = "4092f6388f2fbc19d65d01927d23b7301b28302ef338d5301381aa189686118c"

	testCases := []struct {
		desc  string
		data  string
		valid bool
	}{
		{
			desc:  "valid",
			data:  `{"generated_at": 1, "comment": "c", "files": [{"filename": "a.filter", "size": 1, "hash": "` + hash + `"}]}`,
			valid: true,
		},
		{
			desc: "no files",
			data: `{"generated_at": 1, "files": []}`,
		},
		{
			desc: "duplicate",
			data: `{"files": [{"filename": "a.filter", "size": 1, "hash": "` + hash + `"}, {"filename": "a.filter", "size": 1, "hash": "` + hash + `"}]}`,
		},
		{
			desc: "path traversal",
			data: `{"files": [{"filename": "../a.filter", "size": 1, "hash": "` + hash + `"}]}`,
		},
		{
			desc: "short hash",
			data: `{"files": [{"filename": "a.filter", "size": 1, "hash": "abcd"}]}`,
		},
		{
			desc: "zero size",
			data: `{"files": [{"filename": "a.filter", "size": 0, "hash": "` + hash + `"}]}`,
		},
		{
			desc: "not JSON",
			data: `<html>`,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			_, err := parseManifest([]byte(test.data))
			if test.valid && err != nil {
				t.Errorf("unexpected error: %v", err)
			}

			if !test.valid && err == nil {
				t.Error("expected an error")
			}
		})
	}
}
