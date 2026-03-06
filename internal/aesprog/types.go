package aesprog

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

const BlockSize = 16
const KeySize = 16

type Mode int
type Padding int

const (
	ModeUnset Mode = iota
	ModeECB
	ModeCBC
	ModeCFB
	ModeOFB
	ModeCTR
)
const (
	PadUnset Padding = iota
	PadNone
	PadPKCS7
)

var (
	ErrKeyNotSet          = errors.New("ключ не поставлен")
	ErrModeNotSet         = errors.New("режим не выбран")
	ErrDataIsEmpty        = errors.New("Пустые данные")
	ErrInvalidKeyLen      = errors.New("неверная длина ключа (нужно 16 байт)")
	ErrInvalidBlockLen    = errors.New("неверная длина блока")
	ErrInvalidPadding     = errors.New("ошибка с паддингом")
	ErrInvalidPKCS7       = errors.New("ошибка PKCS7 паддинга")
	ErrCiphertextTooShort = errors.New("слишком короткий шифротекст")
)

type Cipher struct {
	block cipher.Block // тут для AES
	mode  Mode         // тут для режима
	state []byte       // это вектор начального состояния ( Дальше сюда обновляюсь P.S.-новые значения после итерации )

	ctrNonce    [4]byte // nonce
	ctrNonceSet bool
	ctrMsgCtr   uint64 // счётчик сообщений (с гита , "если сложно читать")
}

func NewCipher() *Cipher { return &Cipher{} }
func (c *Cipher) Reset() { c.state = nil }

func (c *Cipher) SetKey(key []byte) error {
	if len(key) != KeySize {
		return ErrInvalidKeyLen
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	c.block = b
	return nil
}
func (c *Cipher) SetMode(mode Mode) error {
	if mode == ModeUnset {
		return ErrModeNotSet
	}
	c.mode = mode
	return nil
}
func (c *Cipher) SetModeString(mode string) error {
	m, err := parseMode(mode)
	if err != nil {
		return err
	}
	return c.SetMode(m)
}
func (c *Cipher) SetIV(iv []byte) error {
	if len(iv) == 0 {
		c.state = nil
		return nil
	}
	if len(iv) != BlockSize {
		return ErrInvalidBlockLen
	}
	c.state = cloneBytes(iv)
	return nil
}
