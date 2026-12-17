package upkisync

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"golang.org/x/crypto/cryptobyte"
)

const (
	indexFilename = "index.bin"
	indexMagic    = "upkiidx1"

	indexHeaderSize   = 8 + 2 + 4  // magic, num_filenames (u16), num_log_ids (u32)
	indexLogEntrySize = 32 + 8 + 2 // log_id, offset (u64), num_entries (u16)
	indexEntrySize    = 2 + 8 + 8  // filter_idx (u16), min_ts (u64), max_ts (u64)

	clubcardVersion = 4
)

type logID [32]byte

// interval is an inclusive range of CT log timestamps, in milliseconds.
type interval struct {
	low, high uint64
}

// coverage is the part of a filter that index.bin describes:
// for each CT log, the range of timestamps the filter covers.
type coverage map[logID]interval

// readCoverage reads the coverage of a clubcard v4 filter.
// It reads only the beginning of the filter: the caller must validate the whole filter.
//
//	uint8    version;    // 4
//	uint8    reserved0;  // 0
//	uint16   count;
//	struct { [32]byte log_id; uint64 low; uint64 high; } coverage[count];
func readCoverage(data []byte) (coverage, error) {
	s := cryptobyte.String(data)

	var version, reserved uint8

	if !s.ReadUint8(&version) || !s.ReadUint8(&reserved) {
		return nil, errors.New("truncated filter header")
	}

	if version != clubcardVersion || reserved != 0 {
		return nil, fmt.Errorf("unsupported filter version %d", version)
	}

	var n uint16
	if !s.ReadUint16(&n) {
		return nil, errors.New("truncated coverage count")
	}

	cov := make(coverage, n)

	for range n {
		var id logID

		var iv interval

		if !s.CopyBytes(id[:]) || !s.ReadUint64(&iv.low) || !s.ReadUint64(&iv.high) {
			return nil, errors.New("truncated coverage")
		}

		if iv.low > iv.high {
			return nil, fmt.Errorf("invalid coverage interval [%d, %d]", iv.low, iv.high)
		}

		if _, ok := cov[id]; ok {
			return nil, errors.New("duplicate log ID in coverage")
		}

		cov[id] = iv
	}

	return cov, nil
}

// encodeIndex builds index.bin (C2SP upki-revocation v1.0.0, "Index file format").
// The filter index of a file is its position in names, and covs[i] is the coverage of names[i].
func encodeIndex(names []string, covs []coverage) ([]byte, error) {
	if len(names) != len(covs) {
		return nil, errors.New("names and coverages differ in length")
	}

	if len(names) > maxFilenames {
		return nil, fmt.Errorf("too many filters: %d", len(names))
	}

	type entry struct {
		filter uint16
		iv     interval
	}

	byLog := make(map[logID][]entry)

	for i, cov := range covs {
		for id, iv := range cov {
			byLog[id] = append(byLog[id], entry{filter: uint16(i), iv: iv})
		}
	}

	ids := make([]logID, 0, len(byLog))
	for id, entries := range byLog {
		if len(entries) > 1<<16-1 {
			return nil, fmt.Errorf("too many entries for a log: %d", len(entries))
		}

		slices.SortFunc(entries, func(a, b entry) int { return cmp.Compare(a.filter, b.filter) })

		ids = append(ids, id)
	}

	slices.SortFunc(ids, func(a, b logID) int { return bytes.Compare(a[:], b[:]) })

	size := indexHeaderSize + len(names)*maxFilenameLen + len(ids)*indexLogEntrySize
	for _, id := range ids {
		size += len(byLog[id]) * indexEntrySize
	}

	buf := make([]byte, 0, size)

	buf = append(buf, indexMagic...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(names)))
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(ids)))

	for _, name := range names {
		if len(name) > maxFilenameLen {
			return nil, fmt.Errorf("filename too long: %q", name)
		}

		var slot [maxFilenameLen]byte
		copy(slot[:], name)
		buf = append(buf, slot[:]...)
	}

	offset := uint64(indexHeaderSize + len(names)*maxFilenameLen + len(ids)*indexLogEntrySize)

	for _, id := range ids {
		n := len(byLog[id])

		buf = append(buf, id[:]...)
		buf = binary.BigEndian.AppendUint64(buf, offset)
		buf = binary.BigEndian.AppendUint16(buf, uint16(n))

		offset += uint64(n * indexEntrySize)
	}

	for _, id := range ids {
		for _, e := range byLog[id] {
			buf = binary.BigEndian.AppendUint16(buf, e.filter)
			buf = binary.BigEndian.AppendUint64(buf, e.iv.low)
			buf = binary.BigEndian.AppendUint64(buf, e.iv.high)
		}
	}

	return buf, nil
}
