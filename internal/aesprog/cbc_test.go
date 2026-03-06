package aesprog

import (
	"bytes"
	"crypto/aes"
	LIBA_cipher "crypto/cipher"
	"testing"
)

func KeyAndMode(t *testing.T, c *Cipher, key []byte) {
	t.Helper()
	if err := c.SetKey(key); err != nil {
		t.Fatalf("SetKey: %v", err)
	}
	if err := c.SetMode(ModeCBC); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
}
func TestCBC_LIB_Encrypt_LAB_Decrypt(t *testing.T) {
	key := []byte("1234567890abcdef") // 16 байт
	iv := []byte("fedcba0987654321")  // ТОЖЕ
	cases := [][]byte{[]byte("A"), []byte("123456789012345"), []byte("1234567890123456"), []byte("hello CBC mode!!!"), []byte("this is a message for CBC validation")}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, pt := range cases {
		padded := pkcs7Pad(pt)
		ct := make([]byte, len(padded))                                        // выделяю память для шифротекста
		mode := LIBA_cipher.NewCBCEncrypter(block, append([]byte(nil), iv...)) // стандартная библиотека + копия iv
		mode.CryptBlocks(ct, padded)                                           // шифрую, результат в ct

		c := NewCipher() // МОЯ реализация Расшифрования
		KeyAndMode(t, c, key)
		got, err := c.Decrypt(ct, iv)
		if err != nil {
			t.Fatalf("РАсшифрование вышло с ошибкой %q: %v", pt, err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("не совпадает\nЖДАЛИ: %q\nполучили : %q", pt, got)
		}
	}
}
func TestCBC_LAB_Encrypt_LIB_Decrypt(t *testing.T) {
	key := []byte("1234567890abcdef")
	iv := []byte("fedcba0987654321")
	cases := [][]byte{[]byte("A"), []byte("123456789012345"), []byte("1234567890123456"), []byte("hello CBC mode!!!"), []byte("this is a longer message for CBC validation")}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, pt := range cases {
		c := NewCipher() // МОЯ реализация Шифрования
		KeyAndMode(t, c, key)

		fullCT, err := c.Encrypt(pt, iv)
		if err != nil {
			t.Fatalf("Ошика шифрования %q: %v", pt, err)
		}
		if len(fullCT) < BlockSize {
			t.Fatalf("слишком короткий шифротекст для %q: %d байт", pt, len(fullCT))
		}
		gotIV := fullCT[:BlockSize]
		//ct := fullCT[BlockSize:] // т.к расшифровываю стдшкой, которая не знает про IV в начале
		var ct []byte
		if !bytes.Equal(gotIV, iv) {
			t.Fatalf("не совпадает iv \nЖДАЛИ: %x\nполучили : %x", iv, gotIV)
		}
		raw := make([]byte, len(ct))
		mode := LIBA_cipher.NewCBCDecrypter(block, append([]byte(nil), iv...)) // стандартная библиотека + копия iv
		mode.CryptBlocks(raw, ct)

		got, err := pkcs7Unpad(raw)
		if err != nil {
			t.Fatalf("ошибка расшифрования %q: %v", pt, err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatalf("не совпадает\nЖДАЛИ: %q\nполучили : %q", pt, got)
		}
	}
}
