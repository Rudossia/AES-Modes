package aesprog

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"strings"
)

func parseMode(s string) (Mode, error) {
	m := strings.TrimSpace(strings.ToUpper(s))
	switch m {
	case "ECB":
		return ModeECB, nil
	case "CBC":
		return ModeCBC, nil
	case "CFB":
		return ModeCFB, nil
	case "OFB":
		return ModeOFB, nil
	case "CTR":
		return ModeCTR, nil
	default:
		return ModeUnset, ErrModeNotSet
	}
}

func parsePadding(s string) (Padding, error) {
	p := strings.TrimSpace(strings.ToUpper(s))
	switch p {
	case "NON", "NONE":
		return PadNone, nil
	case "PKCS7":
		return PadPKCS7, nil
	default:
		return PadUnset, ErrInvalidPadding
	}
}

func needsState(m Mode) bool {
	return m == ModeCBC || m == ModeCFB || m == ModeOFB || m == ModeCTR
}

func isStreamMode(m Mode) bool {
	return m == ModeCFB || m == ModeOFB || m == ModeCTR
}

func genRandomIV() ([]byte, error) {
	iv := make([]byte, BlockSize)
	_, err := io.ReadFull(rand.Reader, iv)
	return iv, err
}

func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
func pkcs7Pad(in []byte) []byte {
	padLen := BlockSize - (len(in) % BlockSize)
	if padLen == 0 {
		padLen = BlockSize
	}
	out := make([]byte, len(in)+padLen)
	copy(out, in)
	for i := len(in); i < len(out); i++ {
		out[i] = byte(padLen)
	}
	return out
}
func pkcs7Unpad(in []byte) ([]byte, error) {
	if len(in) == 0 || (len(in)%BlockSize) != 0 {
		return nil, ErrInvalidPKCS7
	}
	padLen := int(in[len(in)-1])
	if padLen <= 0 || padLen > BlockSize {
		return nil, ErrInvalidPKCS7
	}
	for i := len(in) - padLen; i < len(in); i++ {
		if in[i] != byte(padLen) {
			return nil, ErrInvalidPKCS7
		}
	}
	return in[:len(in)-padLen], nil
}
func xorBytes(dst, a, b []byte) {
	for i := 0; i < len(dst); i++ {
		dst[i] = a[i] ^ b[i]
	}
}
func xorBlock(dst, a, b []byte) {
	for i := 0; i < BlockSize; i++ {
		dst[i] = a[i] ^ b[i]
	}
}

func shiftAppend(state []byte, tail []byte) {
	n := len(tail)
	if n <= 0 || n > BlockSize {
		return
	}
	if n == BlockSize {
		copy(state, tail)
		return
	}
}
func incCounter(counter []byte) {
	for i := BlockSize - 1; i >= BlockSize-4; i-- {
		counter[i]++
		if counter[i] != 0 {
			break
		}
	}
}

func (c *Cipher) defaultPaddingString() string {
	if c.mode == ModeCBC || c.mode == ModeECB {
		return "PKCS7"
	}
	return "NON"
}

func (c *Cipher) genCTRInitialState() ([]byte, error) {
	if !c.ctrNonceSet {
		if _, err := io.ReadFull(rand.Reader, c.ctrNonce[:]); err != nil {
			return nil, err
		}
		c.ctrNonceSet = true
	}
	st := make([]byte, BlockSize)
	copy(st[0:4], c.ctrNonce[:])
	binary.BigEndian.PutUint64(st[4:12], c.ctrMsgCtr)
	st[12], st[13], st[14], st[15] = 0, 0, 0, 1

	c.ctrMsgCtr++
	return st, nil
}
