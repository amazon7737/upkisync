package upkisync

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestEncodeIndex(t *testing.T) {
	a, b := logID{1}, logID{2}

	covs := []coverage{
		{b: {low: 10, high: 20}, a: {low: 1, high: 2}},
		{a: {low: 3, high: 4}},
	}

	got, err := encodeIndex([]string{"x.filter", "y.filter.delta"}, covs)
	if err != nil {
		t.Fatal(err)
	}

	want := []byte(indexMagic)
	want = binary.BigEndian.AppendUint16(want, 2)
	want = binary.BigEndian.AppendUint32(want, 2)
	want = append(want, slot("x.filter")...)
	want = append(want, slot("y.filter.delta")...)

	// Log directory, sorted by log ID: a has 2 entries, b has 1.
	sections := uint64(indexHeaderSize + 2*maxFilenameLen + 2*indexLogEntrySize)
	want = append(want, a[:]...)
	want = binary.BigEndian.AppendUint64(want, sections)
	want = binary.BigEndian.AppendUint16(want, 2)
	want = append(want, b[:]...)
	want = binary.BigEndian.AppendUint64(want, sections+2*indexEntrySize)
	want = binary.BigEndian.AppendUint16(want, 1)

	want = appendEntry(want, 0, 1, 2)
	want = appendEntry(want, 1, 3, 4)
	want = appendEntry(want, 0, 10, 20)

	if string(got) != string(want) {
		t.Errorf("got\n%x\nwant\n%x", got, want)
	}
}

func TestReadCoverage(t *testing.T) {
	data := readFixture(t)

	cov, err := readCoverage(data)
	if err != nil {
		t.Fatal(err)
	}

	if len(cov) == 0 {
		t.Fatal("empty coverage")
	}

	for id, iv := range cov {
		if iv.low > iv.high {
			t.Errorf("%x: invalid interval %+v", id, iv)
		}
	}

	// An index built from the coverage is accepted by a UPKI reader.
	dir := t.TempDir()

	index, err := encodeIndex([]string{fixture}, []coverage{cov})
	if err != nil {
		t.Fatal(err)
	}

	for name, content := range map[string][]byte{indexFilename: index, fixture: data} {
		err = os.WriteFile(filepath.Join(dir, name), content, 0o644)
		if err != nil {
			t.Fatal(err)
		}
	}

	assertReadable(t, dir)
}

func TestReadCoverage_invalid(t *testing.T) {
	testCases := map[string][]byte{
		"empty":             {},
		"version 3":         {3, 0, 0, 0},
		"reserved":          {4, 1, 0, 0},
		"truncated count":   {4, 0, 0},
		"truncated entries": {4, 0, 0, 1, 1, 2, 3},
	}

	for desc, data := range testCases {
		t.Run(desc, func(t *testing.T) {
			_, err := readCoverage(data)
			if err == nil {
				t.Error("expected an error")
			}
		})
	}
}

func slot(name string) []byte {
	var s [maxFilenameLen]byte
	copy(s[:], name)

	return s[:]
}

func appendEntry(b []byte, filter uint16, low, high uint64) []byte {
	b = binary.BigEndian.AppendUint16(b, filter)
	b = binary.BigEndian.AppendUint64(b, low)

	return binary.BigEndian.AppendUint64(b, high)
}
