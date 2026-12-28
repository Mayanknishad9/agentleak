package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"unicode/utf16"
	"unicode/utf8"
)

// errInvalidUTF16 is returned by RedactFile for a log it can't write back unchanged.
var errInvalidUTF16 = errors.New("it is not valid UTF-16, so it was left unchanged. Delete it if you don't need it")

// logReader reads a log as UTF-8. A UTF-16 log that starts with a byte order
// mark is decoded on the way; any other file is read as it is.
type logReader struct {
	*bufio.Reader
	utf16 *utf16Decoder // nil unless the log is UTF-16
	start int64         // the byte position of the first line
}

// newLogReader starts reading at offset, a byte position at the start of a line.
func newLogReader(fh *os.File, offset int64) (*logReader, error) {
	var mark [2]byte
	if _, err := fh.ReadAt(mark[:], 0); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var order binary.ByteOrder
	switch mark {
	case [2]byte{0xFF, 0xFE}:
		order = binary.LittleEndian
	case [2]byte{0xFE, 0xFF}:
		order = binary.BigEndian
	}
	if order != nil && (offset < 2 || offset%2 != 0) {
		offset = 2 // after the mark; an odd offset means that the file was rewritten
	}
	if _, err := fh.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}
	r := bufio.NewReaderSize(fh, 1<<20)
	if order == nil {
		return &logReader{Reader: r, start: offset}, nil
	}
	d := &utf16Decoder{src: r, order: order}
	return &logReader{Reader: bufio.NewReaderSize(d, 1<<20), utf16: d, start: offset}, nil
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
// after writing the byte order mark.
func (l *logReader) writer(dst *bufio.Writer) (io.Writer, error) {
	if l.utf16 == nil {
		return dst, nil
	}
	e := utf16Encoder{dst, l.utf16.order}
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
