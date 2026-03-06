package aesprog

import "bytes"

func (c *Cipher) Encrypt(data []byte, iv []byte) ([]byte, error) {
	if c.block == nil {
		return nil, ErrKeyNotSet
	}
	if c.mode == ModeUnset {
		return nil, ErrModeNotSet
	}
	if len(data) == 0 {
		return nil, ErrDataIsEmpty
	}
	padStr := c.defaultPaddingString()
	c.Reset()
	needState := needsState(c.mode)
	prefix := []byte{}
	if needState && len(iv) > 0 {
		if err := c.SetIV(iv); err != nil {
			return nil, err
		}
		prefix = cloneBytes(iv)
	}
	out := make([]byte, 0, len(data)+2*BlockSize)
	if len(prefix) > 0 {
		out = append(out, prefix...)
	}
	for off := 0; off < len(data); off += BlockSize {
		rem := len(data) - off
		n := BlockSize
		if rem < BlockSize {
			n = rem
		}
		chunk := data[off : off+n]
		isFinal := off+n == len(data)
		blk, err := c.ProcessBlockEncrypt(chunk, isFinal, padStr)
		if err != nil {
			return nil, err
		}
		out = append(out, blk...)
	}
	return out, nil
}
func (c *Cipher) ProcessBlockEncrypt(data []byte, isFinalBlock bool, padding string) ([]byte, error) {
	if c.block == nil {
		return nil, ErrKeyNotSet
	}
	if c.mode == ModeUnset {
		return nil, ErrModeNotSet
	}

	pad, err := parsePadding(padding)
	if err != nil {
		return nil, err
	}

	needState := needsState(c.mode)
	prefixIV := false
	if needState && c.state == nil {
		var iv []byte
		var err error
		if c.mode == ModeCTR {
			iv, err = c.genCTRInitialState()
		} else {
			iv, err = genRandomIV()
		}
		if err != nil {
			return nil, err
		}
		c.state = iv
		prefixIV = true
	}
	in := data
	switch pad {
	case PadPKCS7:
		if isFinalBlock {
			in = pkcs7Pad(in)
		} else if len(in) != BlockSize {
			return nil, ErrInvalidBlockLen
		}
	case PadNone:
		if !(isFinalBlock && isStreamMode(c.mode) && len(in) <= BlockSize) {
			if len(in) != BlockSize {
				return nil, ErrInvalidBlockLen
			}
		}
	default:
		return nil, ErrInvalidPadding
	}

	out := make([]byte, 0, len(in)+BlockSize)
	if prefixIV {
		out = append(out, c.state...)
	}
	var tmp [BlockSize]byte
	for off := 0; off < len(in); { // может быть больше блока, если паддинг
		rem := len(in) - off
		n := BlockSize
		if rem < BlockSize {
			n = rem
		}
		pb := in[off : off+n]
		off += n
		var cb []byte
		switch c.mode {
		case ModeECB:
			if n != BlockSize {
				return nil, ErrInvalidBlockLen
			}
			cb, err = c.BlockCipherEncrypt(pb) // чисто блок шифруется
		case ModeCBC:
			if n != BlockSize {
				return nil, ErrInvalidBlockLen
			}
			xorBlock(tmp[:], pb, c.state)          // 1)так, тут сначала ксор ( текст + состояние) (по презентации)
			cb, err = c.BlockCipherEncrypt(tmp[:]) //2) рез. мы шифруем
			if err == nil {
				copy(c.state, cb) //3) новое состояние - шифротекст прошлого блока
			} //вроде всё
		case ModeCFB:
			stream, err := c.BlockCipherEncrypt(c.state) // 1) шифруем состояние
			if err != nil {
				return nil, err
			}
			cb = make([]byte, n)         // для результата
			xorBytes(cb, pb, stream[:n]) // 2) ксорим текст с резом от первого.
			shiftAppend(c.state, cb)     // 3) сдвигаем состояние и добавляем в конец шифротекст текущего блока
		case ModeOFB:
			next, err := c.BlockCipherEncrypt(c.state) // как прошлый
			if err != nil {
				return nil, err
			}
			copy(c.state, next) // поменяли чтобы перейти к след блоку
			cb = make([]byte, n)
			xorBytes(cb, pb, c.state[:n]) // ксорнули
		case ModeCTR:
			stream, err := c.BlockCipherEncrypt(c.state) // шифруем сост.
			if err != nil {
				return nil, err
			}
			cb = make([]byte, n)
			xorBytes(cb, pb, stream[:n]) // ксорим текст с резом от первого.
			incCounter(c.state)          // инкрементируем счетчик
		default:
			return nil, ErrModeNotSet
		}
		if err != nil {
			return nil, err
		}
		out = append(out, cb...) // добавляем к результату
	}
	if isFinalBlock {
		switch c.mode {

		case ModeCBC, ModeCFB, ModeOFB:
			c.state = nil
		}
	}
	return out, nil
}
func (c *Cipher) BlockCipherEncrypt(block16 []byte) ([]byte, error) {
	if c.block == nil {
		return nil, ErrKeyNotSet
	}
	if len(block16) != BlockSize {
		return nil, ErrInvalidBlockLen
	}
	out := make([]byte, BlockSize)
	c.block.Encrypt(out, block16)
	return out, nil
}

// РАСшифрование !!!!!!!!!!!!!!!!!!!!!!!!!!

func (c *Cipher) Decrypt(data []byte, iv []byte) ([]byte, error) {
	if c.block == nil {
		return nil, ErrKeyNotSet
	}
	if c.mode == ModeUnset {
		return nil, ErrModeNotSet
	}
	padStr := c.defaultPaddingString()
	c.Reset()
	needState := needsState(c.mode)
	if needState {
		if len(iv) > 0 {
			if err := c.SetIV(iv); err != nil { // если IV есть то  с ним
				return nil, err
			}
			if len(data) >= BlockSize && bytes.Equal(data[:BlockSize], iv) {
				data = data[BlockSize:]
			}
		} else { // если IV нет, то пытаюсь ловить его в начале.
			if len(data) < BlockSize {
				return nil, ErrCiphertextTooShort
			}
			if err := c.SetIV(data[:BlockSize]); err != nil {
				return nil, err
			}
			data = data[BlockSize:] // сдвигаю, убирая IV в начале
		}
	}
	if (c.mode == ModeECB || c.mode == ModeCBC) && (len(data)%BlockSize != 0) {
		return nil, ErrCiphertextTooShort
	}
	out := make([]byte, 0, len(data))
	if len(data) == 0 {
		return nil, ErrDataIsEmpty
	}
	for off := 0; off < len(data); off += BlockSize { // может быть больше блока, если паддинг
		rem := len(data) - off
		n := BlockSize
		if rem < BlockSize {
			n = rem
		}
		chunk := data[off : off+n]
		isFinal := off+n == len(data)

		blk, err := c.ProcessBlockDecrypt(chunk, isFinal, padStr)
		if err != nil {
			return nil, err
		}
		out = append(out, blk...)
	}
	return out, nil
}
func (c *Cipher) ProcessBlockDecrypt(data []byte, isFinalBlock bool, padding string) ([]byte, error) {
	if c.block == nil {
		return nil, ErrKeyNotSet
	}
	if c.mode == ModeUnset {
		return nil, ErrModeNotSet
	}
	pad, err := parsePadding(padding)
	if err != nil {
		return nil, err
	}
	needState := needsState(c.mode)
	if needState && c.state == nil {
		if len(data) != BlockSize {
			return nil, ErrCiphertextTooShort
		}
		c.state = cloneBytes(data)
		return []byte{}, nil
	}
	if pad == PadPKCS7 && len(data) != BlockSize {
		return nil, ErrInvalidBlockLen
	}
	if pad == PadNone {
		if !(isFinalBlock && isStreamMode(c.mode) && len(data) <= BlockSize) {
			if len(data) != BlockSize {
				return nil, ErrInvalidBlockLen
			}
		}
	}
	n := len(data)
	if n == 0 {
		return []byte{}, nil
	}
	var pb []byte
	switch c.mode {
	case ModeECB:
		if n != BlockSize {
			return nil, ErrInvalidBlockLen
		}
		plain, e := c.BlockCipherDecrypt(data) // просто блок расшифровывается
		if e != nil {
			return nil, e
		}
		pb = plain

	case ModeCBC:
		if n != BlockSize {
			return nil, ErrInvalidBlockLen
		}
		dec, e := c.BlockCipherDecrypt(data) // 1) расшифровываем блок
		if e != nil {
			return nil, e
		}
		plain := make([]byte, BlockSize)
		xorBytes(plain, dec, c.state) // 2) ксор с сост. , чтобы получить текст
		copy(c.state, data)           // 3) новое состояние - шифротекст текущего блока
		pb = plain
		// вроде всё по презе.
	case ModeCFB:
		stream, e := c.BlockCipherEncrypt(c.state) // 1) шифруем состояние
		if e != nil {
			return nil, e
		}
		plain := make([]byte, n)
		xorBytes(plain, data, stream[:n]) // 2) ксорим шифротекст с резом от первого =  текст
		shiftAppend(c.state, data)        // 3) сдвигаем состояние
		pb = plain

	case ModeOFB:
		next, e := c.BlockCipherEncrypt(c.state) // как прошлый
		if e != nil {
			return nil, e
		}
		copy(c.state, next) // ток сдвигаем раньше
		plain := make([]byte, n)
		xorBytes(plain, data, c.state[:n]) // теперь ксор.
		pb = plain

	case ModeCTR:
		stream, e := c.BlockCipherEncrypt(c.state) // шифпруем сост.
		if e != nil {
			return nil, e
		}
		plain := make([]byte, n)
		xorBytes(plain, data, stream[:n]) // ксорим шифротекст с резом от первого = текст
		incCounter(c.state)               // инкрементируем счетчик
		pb = plain

	default:
		return nil, ErrModeNotSet
	}
	if pad == PadPKCS7 && isFinalBlock {
		unp, e := pkcs7Unpad(pb) // удаляем паддинг если финальный
		if e != nil {
			return nil, e
		}
		return unp, nil
	}
	if isFinalBlock {
		switch c.mode {
		case ModeCBC, ModeCFB, ModeOFB:
			c.state = nil
		}
	}

	return pb, nil
}
func (c *Cipher) BlockCipherDecrypt(block16 []byte) ([]byte, error) {
	if c.block == nil {
		return nil, ErrKeyNotSet
	}
	if len(block16) != BlockSize {
		return nil, ErrInvalidBlockLen
	}
	out := make([]byte, BlockSize)
	c.block.Decrypt(out, block16)
	return out, nil
}
