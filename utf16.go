package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// errInvalidUTF16 is returned by RedactFile for a log it can't write back unchanged.
var errInvalidUTF16 = errors.New("it is not valid UTF-16, so it was left unchanged. Delete it if you don't need it")

// logReader reads a log as UTF-8. A UTF-16 log is decoded on the way; any other
// file is read as it is.
type logReader struct {
	*bufio.Reader
	utf16  *utf16Decoder // nil unless the log is UTF-16
	marked bool          // the log starts with a byte order mark
	start  int64         // the byte position of the first line
}

// newLogReader starts reading at offset, a byte position at the start of a line.
// The encoding always comes from the start of the file, wherever offset is.
func newLogReader(fh *os.File, offset int64) (*logReader, error) {
	head := make([]byte, utf16HeadSize)
	n, err := fh.ReadAt(head, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	head = head[:n]
	var order binary.ByteOrder
	var first int64 // the byte position after the mark, if there is one
	switch {
	case bytes.HasPrefix(head, []byte{0xFF, 0xFE}):
		order, first = binary.LittleEndian, 2
	case bytes.HasPrefix(head, []byte{0xFE, 0xFF}):
		order, first = binary.BigEndian, 2
	default:
		order = guessUTF16(head)
	}
	if order != nil && (offset < first || offset%2 != 0) {
		offset = first // an odd offset means that the file was rewritten
	}
	if _, err := fh.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}
	r := bufio.NewReaderSize(fh, 1<<20)
	if order == nil {
		return &logReader{Reader: r, start: offset}, nil
	}
	d := &utf16Decoder{src: r, order: order}
	return &logReader{Reader: bufio.NewReaderSize(d, 1<<20), utf16: d, marked: first > 0, start: offset}, nil
}

// utf16HeadSize is how much of a file guessUTF16 looks at. It is even.
const utf16HeadSize = 8192

// guessUTF16 returns the byte order of UTF-16 text without a byte order mark,
// or nil. head is the first utf16HeadSize bytes of the file, or all of it.
//
// ASCII characters have a zero byte in UTF-16, always on the same side of the
// pair, and that side gives the byte order. fix rewrites the file, so any doubt
// means nil: the zero bytes then make the file binary, and it is skipped.
func guessUTF16(head []byte) binary.ByteOrder {
	full := len(head) == utf16HeadSize
	head = head[:len(head)&^1] // the decoder reports an odd last byte
	var zeros [2]int           // on the first and on the second side of the pairs
	for i, b := range head {
		if b == 0 {
			zeros[i%2]++
		}
	}
	var order binary.ByteOrder
	switch {
	case zeros[0] == 0 && zeros[1] > 0:
		order = binary.LittleEndian
	case zeros[1] == 0 && zeros[0] > 0:
		order = binary.BigEndian
	default:
		return nil
	}
	// A few stray zero bytes in UTF-8 text can be on one side too. In a UTF-16
	// log, JSON and spaces make far more than one character in ten ASCII.
	if units := len(head) / 2; (zeros[0]+zeros[1])*10 < units {
		return nil
	}
	if last := order.Uint16(head[len(head)-2:]); full && last >= 0xD800 && last < 0xDC00 {
		head = head[:len(head)-2] // the other half of this character is after head
	}
	d := &utf16Decoder{src: bufio.NewReader(bytes.NewReader(head)), order: order}
	for {
		r, err := d.readRune()
		if err != nil {
			return order
		}
		if d.invalid || !isLogRune(r) {
			return nil
		}
	}
}

// isLogRune reports whether r can be in a text log. Of the control characters
// that is only a tab, a line end and the escape that starts a terminal color.
func isLogRune(r rune) bool {
	switch r {
	case '\t', '\n', '\r', '\x1b':
		return true
	case 0xFFFE, 0xFFFF: // not characters, but common in binary files
		return false
	}
	return !unicode.IsControl(r)
}

// size is the number of bytes that text takes up in the log.
func (l *logReader) size(text []byte) int64 {
	if l.utf16 == nil {
		return int64(len(text))
	}
	var n int64
	for _, r := range string(text) {
		n += int64(2 * utf16.RuneLen(r))
	}
	return n
}

// writer returns where to write UTF-8 text so that dst gets the log's encoding,
// after writing the byte order mark if the log has one.
func (l *logReader) writer(dst *bufio.Writer) (io.Writer, error) {
	if l.utf16 == nil {
		return dst, nil
	}
	e := utf16Encoder{dst, l.utf16.order}
	if !l.marked {
		return e, nil
	}
	_, err := e.Write([]byte("\uFEFF"))
	return e, err
}

// utf16Decoder turns UTF-16 into UTF-8. Like the standard library, it replaces
// an unpaired surrogate or an odd last byte with U+FFFD, and it sets invalid.
type utf16Decoder struct {
	src     *bufio.Reader
	order   binary.ByteOrder
	invalid bool
	buf     [utf8.UTFMax]byte
	pending []byte // the part of buf that is not returned yet
}

func (d *utf16Decoder) Read(p []byte) (n int, err error) {
	for n < len(p) {
		if len(d.pending) == 0 {
			r, err := d.readRune()
			if err != nil {
				return n, err
			}
			d.pending = utf8.AppendRune(d.buf[:0], r)
		}
		c := copy(p[n:], d.pending)
		n, d.pending = n+c, d.pending[c:]
	}
	return n, nil
}

func (d *utf16Decoder) readRune() (rune, error) {
	b, err := d.src.Peek(2)
	if len(b) == 0 {
		return 0, err
	}
	if len(b) == 1 {
		d.src.Discard(1)
		d.invalid = true
		return utf8.RuneError, nil
	}
	r := rune(d.order.Uint16(b))
	d.src.Discard(2)
	if !utf16.IsSurrogate(r) {
		return r, nil
	}
	if b, _ := d.src.Peek(2); len(b) == 2 {
		if pair := utf16.DecodeRune(r, rune(d.order.Uint16(b))); pair != utf8.RuneError {
			d.src.Discard(2)
			return pair, nil
		}
	}
	d.invalid = true
	return utf8.RuneError, nil
}

// utf16Encoder writes UTF-8 text as UTF-16. Each Write must hold whole characters.
type utf16Encoder struct {
	dst   *bufio.Writer
	order binary.ByteOrder
}

func (e utf16Encoder) Write(p []byte) (int, error) {
	var b [2]byte
	for i := 0; i < len(p); {
		r, size := utf8.DecodeRune(p[i:])
		for _, unit := range utf16.AppendRune(nil, r) {
			e.order.PutUint16(b[:], unit)
			if _, err := e.dst.Write(b[:]); err != nil {
				return i, err
			}
		}
		i += size
	}
	return len(p), nil
}
