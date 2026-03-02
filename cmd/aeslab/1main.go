package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"krypto/1_lab/internal/aesprog"
	"os"
	"strings"
)

func mustDecodeHex(s string) []byte {
	s = strings.TrimSpace(s)
	b, err := hex.DecodeString(s)
	if err != nil {
		os.Exit(1)
	}
	return b
}
func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		os.Exit(1)
	}
	return b
}
func main() {
	mode := flag.String("mode", "CBC", "режим: ECB|CBC|CFB|OFB|CTR")
	text := flag.String("text", "", "строка для шифрования")
	keyHex := flag.String("key", "", "ключ 16 байт в hex. если пусто - сгенерируется")
	ivHex := flag.String("iv", "", "IV/счётчик 16 байт в hex. если пусто - сгенерируется автоматически при Encrypt")
	ctHex := flag.String("ct", "", "шифртекст в hex (расшифрования). если задан - выполняется Decrypt")
	flag.Parse()
	var key []byte
	if *keyHex == "" {
		key = randBytes(16)
	} else {
		key = mustDecodeHex(*keyHex)
		if len(key) != 16 {
			fmt.Printf("ошибка: key должен быть 16 байт, сейчас %d байт\n", len(key))
			os.Exit(1)
		}
	}
	var iv []byte
	if *ivHex != "" {
		iv = mustDecodeHex(*ivHex)
		if len(iv) != 16 {
			fmt.Printf("ошибка: iv должен быть 16 байт, сейчас %d байт\n", len(iv))
			os.Exit(1)
		}
	} else {
		iv = nil
	}
	c := aesprog.NewCipher()
	if err := c.SetKey(key); err != nil {
		fmt.Println("Ошибка в установке ключа:", err)
		os.Exit(1)
	}
	if err := c.SetModeString(*mode); err != nil {
		fmt.Println("ОШибка в установке режима:", err)
		os.Exit(1)
	}
	if *ctHex != "" {
		ct := mustDecodeHex(*ctHex)
		pt, err := c.Decrypt(ct, iv)
		if err != nil {
			fmt.Println("Ошибка Расшифрования:", err)
			os.Exit(1)
		}
		fmt.Println("Режим:", strings.ToUpper(*mode))
		fmt.Println("Ключ :", hex.EncodeToString(key))
		if iv != nil {
			fmt.Println("IV:", hex.EncodeToString(iv))
		} else {
			fmt.Println("IV : (берётся из первых 16 байт ct, если режим требует IV)")
		}
		fmt.Println("шифротекст :", hex.EncodeToString(ct))
		fmt.Println("текст:", string(pt))
		return
	}
	if *text == "" {
		fmt.Println("нужно задать -text (для шифрования) или -ct (для расшифрования)")
		flag.Usage()
		os.Exit(1)
	}
	ptIn := []byte(*text)

	ct, err := c.Encrypt(ptIn, iv)
	if err != nil {
		fmt.Println("Encrypt error:", err)
		os.Exit(1)
	}
	var usedIV []byte
	upMode := strings.ToUpper(*mode)
	if upMode == "CBC" || upMode == "CFB" || upMode == "OFB" || upMode == "CTR" {
		if iv != nil {
			usedIV = iv
		} else if len(ct) >= 16 {
			usedIV = ct[:16]
		}
	}
	fmt.Println("Режим:", upMode)
	fmt.Println("Ключ :", hex.EncodeToString(key))
	if usedIV != nil {
		fmt.Println("IV:", hex.EncodeToString(usedIV))
	} else {
		fmt.Println("IV : не используется в этом режиме")
	}
	fmt.Println("текст:", *text)
	fmt.Println("шифротекст:", hex.EncodeToString(ct))

	c2 := aesprog.NewCipher()
	_ = c2.SetKey(key)
	_ = c2.SetModeString(*mode)

	ptOut, err := c2.Decrypt(ct, nil)
	if err != nil {
		fmt.Println("ОШибка расшифрования:", err)
		os.Exit(1)
	}
	fmt.Println("Расшифровано :", string(ptOut))
}
