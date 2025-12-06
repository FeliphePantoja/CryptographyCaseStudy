namespace CryptographyCaseStudy
{
    /*
     * Attention: This implementation is functional and educational. In production, prioritize robust APIs that apply side-channel mitigation, validation, and optimizations.
     * Atenção: esta implementação é funcional e didática. Em produção, priorize APIs robustas que aplicam mitigação de side-channels, validações e otimizações.
    */

    internal class AES
    {
        private const int Nb = 4; // bloco fixo (palavras)
                                  // S-box
        private static readonly byte[] sbox = new byte[256] {
            0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
            0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
            0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
            0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
            0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
            0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
            0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
            0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
            0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
            0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
            0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
            0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
            0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
            0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
            0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
            0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
        };

        // inverse S-box
        private static readonly byte[] invSbox = new byte[256] {
            0x52,0x09,0x6A,0xD5,0x30,0x36,0xA5,0x38,0xBF,0x40,0xA3,0x9E,0x81,0xF3,0xD7,0xFB,
            0x7C,0xE3,0x39,0x82,0x9B,0x2F,0xFF,0x87,0x34,0x8E,0x43,0x44,0xC4,0xDE,0xE9,0xCB,
            0x54,0x7B,0x94,0x32,0xA6,0xC2,0x23,0x3D,0xEE,0x4C,0x95,0x0B,0x42,0xFA,0xC3,0x4E,
            0x08,0x2E,0xA1,0x66,0x28,0xD9,0x24,0xB2,0x76,0x5B,0xA2,0x49,0x6D,0x8B,0xD1,0x25,
            0x72,0xF8,0xF6,0x64,0x86,0x68,0x98,0x16,0xD4,0xA4,0x5C,0xCC,0x5D,0x65,0xB6,0x92,
            0x6C,0x70,0x48,0x50,0xFD,0xED,0xB9,0xDA,0x5E,0x15,0x46,0x57,0xA7,0x8D,0x9D,0x84,
            0x90,0xD8,0xAB,0x00,0x8C,0xBC,0xD3,0x0A,0xF7,0xE4,0x58,0x05,0xB8,0xB3,0x45,0x06,
            0xD0,0x2C,0x1E,0x8F,0xCA,0x3F,0x0F,0x02,0xC1,0xAF,0xBD,0x03,0x01,0x13,0x8A,0x6B,
            0x3A,0x91,0x11,0x41,0x4F,0x67,0xDC,0xEA,0x97,0xF2,0xCF,0xCE,0xF0,0xB4,0xE6,0x73,
            0x96,0xAC,0x74,0x22,0xE7,0xAD,0x35,0x85,0xE2,0xF9,0x37,0xE8,0x1C,0x75,0xDF,0x6E,
            0x47,0xF1,0x1A,0x71,0x1D,0x29,0xC5,0x89,0x6F,0xB7,0x62,0x0E,0xAA,0x18,0xBE,0x1B,
            0xFC,0x56,0x3E,0x4B,0xC6,0xD2,0x79,0x20,0x9A,0xDB,0xC0,0xFE,0x78,0xCD,0x5A,0xF4,
            0x1F,0xDD,0xA8,0x33,0x88,0x07,0xC7,0x31,0xB1,0x12,0x10,0x59,0x27,0x80,0xEC,0x5F,
            0x60,0x51,0x7F,0xA9,0x19,0xB5,0x4A,0x0D,0x2D,0xE5,0x7A,0x9F,0x93,0xC9,0x9C,0xEF,
            0xA0,0xE0,0x3B,0x4D,0xAE,0x2A,0xF5,0xB0,0xC8,0xEB,0xBB,0x3C,0x83,0x53,0x99,0x61,
            0x17,0x2B,0x04,0x7E,0xBA,0x77,0xD6,0x26,0xE1,0x69,0x14,0x63,0x55,0x21,0x0C,0x7D
        };

        // Rcon
        private static readonly byte[] Rcon = new byte[255]; // suficiente para necessidades
        static AES()
        {
            // preencher Rcon conforme padrão (poderíamos manter só até 10/14, mas vamos geral)
            Rcon[1] = 0x01;
            for (int i = 2; i < Rcon.Length; i++)
            {
                int v = Rcon[i - 1] << 1;
                if ((Rcon[i - 1] & 0x80) != 0) v ^= 0x11B;
                Rcon[i] = (byte)(v & 0xFF);
            }
        }

        /// <summary>
        /// Gera key schedule genérico (suporta 16/24/32 bytes).
        /// </summary>
        /// <param name="key"></param>
        /// <param name="Nr"></param>
        /// <returns></returns>
        /// <exception cref="ArgumentNullException"></exception>
        /// <exception cref="ArgumentException"></exception>
        public static byte[] KeyExpansionGeneral(byte[] key, out int Nr)
        {
            if (key == null) throw new ArgumentNullException(nameof(key));
            int keyLen = key.Length;
            int Nk;
            if (keyLen == 16) { Nk = 4; Nr = 10; }
            else if (keyLen == 24) { Nk = 6; Nr = 12; }
            else if (keyLen == 32) { Nk = 8; Nr = 14; }
            else throw new ArgumentException("Key must be 16, 24 or 32 bytes.");

            int totalWords = Nb * (Nr + 1); // número de palavras W[0..totalWords-1]
            int expandedBytes = totalWords * 4;
            byte[] expanded = new byte[expandedBytes];

            // copia chave inicial
            Array.Copy(key, 0, expanded, 0, Nk * 4);

            byte[] temp = new byte[4];
            int bytesGenerated = Nk * 4;
            int rconIteration = 1;

            while (bytesGenerated < expandedBytes)
            {
                for (int i = 0; i < 4; i++) temp[i] = expanded[bytesGenerated - 4 + i];

                int wordIndex = bytesGenerated / 4;

                if (wordIndex % Nk == 0)
                {
                    // RotWord
                    byte t = temp[0];
                    temp[0] = temp[1];
                    temp[1] = temp[2];
                    temp[2] = temp[3];
                    temp[3] = t;
                    // SubWord
                    for (int i = 0; i < 4; i++) temp[i] = sbox[temp[i]];
                    // Rcon
                    temp[0] ^= Rcon[rconIteration];
                    rconIteration++;
                }
                else if (Nk > 6 && wordIndex % Nk == 4)
                {
                    // AES-256 specific extra SubWord
                    for (int i = 0; i < 4; i++) temp[i] = sbox[temp[i]];
                }

                int srcPos = bytesGenerated - Nk * 4;
                for (int i = 0; i < 4; i++)
                {
                    expanded[bytesGenerated] = (byte)(expanded[srcPos + i] ^ temp[i]);
                    bytesGenerated++;
                }
            }

            return expanded;
        }

        private static void AddRoundKey(byte[] state, byte[] roundKey, int round)
        {
            int start = round * 16;
            for (int i = 0; i < 16; i++)
                state[i] ^= roundKey[start + i];
        }

        private static void SubBytes(byte[] state)
        {
            for (int i = 0; i < 16; i++) state[i] = sbox[state[i]];
        }

        private static void InvSubBytes(byte[] state)
        {
            for (int i = 0; i < 16; i++) state[i] = invSbox[state[i]];
        }

        private static void ShiftRows(byte[] state)
        {
            byte[] tmp = new byte[16];
            Array.Copy(state, tmp, 16);

            // row 0
            state[0] = tmp[0]; state[4] = tmp[4]; state[8] = tmp[8]; state[12] = tmp[12];
            // row 1
            state[1] = tmp[5]; state[5] = tmp[9]; state[9] = tmp[13]; state[13] = tmp[1];
            // row 2
            state[2] = tmp[10]; state[6] = tmp[14]; state[10] = tmp[2]; state[14] = tmp[6];
            // row 3
            state[3] = tmp[15]; state[7] = tmp[3]; state[11] = tmp[7]; state[15] = tmp[11];
        }

        private static void InvShiftRows(byte[] state)
        {
            byte[] tmp = new byte[16];
            Array.Copy(state, tmp, 16);

            state[0] = tmp[0]; state[4] = tmp[4]; state[8] = tmp[8]; state[12] = tmp[12];
            state[1] = tmp[13]; state[5] = tmp[1]; state[9] = tmp[5]; state[13] = tmp[9];
            state[2] = tmp[10]; state[6] = tmp[14]; state[10] = tmp[2]; state[14] = tmp[6];
            state[3] = tmp[7]; state[7] = tmp[11]; state[11] = tmp[15]; state[15] = tmp[3];
        }

        private static byte xtime(byte x)
        {
            return (byte)(x << 1 ^ ((x & 0x80) != 0 ? 0x1B : 0x00));
        }

        private static byte Multiply(byte a, byte b)
        {
            byte result = 0;
            byte temp = a;
            for (int i = 0; i < 8; i++)
            {
                if ((b & 1 << i) != 0) result ^= temp;
                temp = xtime(temp);
            }
            return result;
        }

        private static void MixColumns(byte[] state)
        {
            for (int c = 0; c < 4; c++)
            {
                int col = 4 * c;
                byte a0 = state[col + 0];
                byte a1 = state[col + 1];
                byte a2 = state[col + 2];
                byte a3 = state[col + 3];

                byte r0 = (byte)(Multiply(0x02, a0) ^ Multiply(0x03, a1) ^ a2 ^ a3);
                byte r1 = (byte)(a0 ^ Multiply(0x02, a1) ^ Multiply(0x03, a2) ^ a3);
                byte r2 = (byte)(a0 ^ a1 ^ Multiply(0x02, a2) ^ Multiply(0x03, a3));
                byte r3 = (byte)(Multiply(0x03, a0) ^ a1 ^ a2 ^ Multiply(0x02, a3));

                state[col + 0] = r0;
                state[col + 1] = r1;
                state[col + 2] = r2;
                state[col + 3] = r3;
            }
        }

        private static void InvMixColumns(byte[] state)
        {
            for (int c = 0; c < 4; c++)
            {
                int col = 4 * c;
                byte a0 = state[col + 0];
                byte a1 = state[col + 1];
                byte a2 = state[col + 2];
                byte a3 = state[col + 3];

                byte r0 = (byte)(Multiply(0x0e, a0) ^ Multiply(0x0b, a1) ^ Multiply(0x0d, a2) ^ Multiply(0x09, a3));
                byte r1 = (byte)(Multiply(0x09, a0) ^ Multiply(0x0e, a1) ^ Multiply(0x0b, a2) ^ Multiply(0x0d, a3));
                byte r2 = (byte)(Multiply(0x0d, a0) ^ Multiply(0x09, a1) ^ Multiply(0x0e, a2) ^ Multiply(0x0b, a3));
                byte r3 = (byte)(Multiply(0x0b, a0) ^ Multiply(0x0d, a1) ^ Multiply(0x09, a2) ^ Multiply(0x0e, a3));

                state[col + 0] = r0;
                state[col + 1] = r1;
                state[col + 2] = r2;
                state[col + 3] = r3;
            }
        }

        /// <summary>
        /// Encrypt single block with dynamic Nr.
        /// </summary>
        /// <param name="input"></param>
        /// <param name="expandedKey"></param>
        /// <param name="Nr"></param>
        /// <returns></returns>
        /// <exception cref="ArgumentException"></exception>
        public static byte[] EncryptBlock(byte[] input, byte[] expandedKey, int Nr)
        {
            if (input.Length != 16) throw new ArgumentException("Block size must be 16 bytes.");
            byte[] state = new byte[16];
            Array.Copy(input, state, 16);

            AddRoundKey(state, expandedKey, 0);

            for (int round = 1; round <= Nr - 1; round++)
            {
                SubBytes(state);
                ShiftRows(state);
                MixColumns(state);
                AddRoundKey(state, expandedKey, round);
            }

            SubBytes(state);
            ShiftRows(state);
            AddRoundKey(state, expandedKey, Nr);

            return state;
        }

        /// <summary>
        /// Decrypt single block with dynamic Nr.
        /// </summary>
        /// <param name="input"></param>
        /// <param name="expandedKey"></param>
        /// <param name="Nr"></param>
        /// <returns></returns>
        /// <exception cref="ArgumentException"></exception>
        public static byte[] DecryptBlock(byte[] input, byte[] expandedKey, int Nr)
        {
            if (input.Length != 16) throw new ArgumentException("Block size must be 16 bytes.");
            byte[] state = new byte[16];
            Array.Copy(input, state, 16);

            AddRoundKey(state, expandedKey, Nr);

            for (int round = Nr - 1; round >= 1; round--)
            {
                InvShiftRows(state);
                InvSubBytes(state);
                AddRoundKey(state, expandedKey, round);
                InvMixColumns(state);
            }

            InvShiftRows(state);
            InvSubBytes(state);
            AddRoundKey(state, expandedKey, 0);

            return state;
        }

        /// <summary>
        /// PKCS7 helpers.
        /// </summary>
        /// <param name="data"></param>
        /// <returns></returns>
        public static byte[] ApplyPkcs7(byte[] data)
        {
            int blockSize = 16;
            int padLen = blockSize - data.Length % blockSize;
            if (padLen == 0) padLen = blockSize;
            byte[] outb = new byte[data.Length + padLen];
            Array.Copy(data, outb, data.Length);
            for (int i = data.Length; i < outb.Length; i++) outb[i] = (byte)padLen;
            return outb;
        }

        public static byte[] RemovePkcs7(byte[] data)
        {
            if (data.Length == 0 || data.Length % 16 != 0) throw new ArgumentException("Invalid padded data");
            int padLen = data[data.Length - 1];
            if (padLen <= 0 || padLen > 16) throw new ArgumentException("Invalid padding");
            for (int i = data.Length - padLen; i < data.Length; i++)
                if (data[i] != padLen) throw new ArgumentException("Invalid padding");
            byte[] outb = new byte[data.Length - padLen];
            Array.Copy(data, 0, outb, 0, outb.Length);
            return outb;
        }

        /// <summary>
        /// CBC encrypt (auto-expands key and uses Nr).
        /// </summary>
        /// <param name="plaintext"></param>
        /// <param name="key"></param>
        /// <param name="iv"></param>
        /// <returns></returns>
        /// <exception cref="ArgumentException"></exception>
        public static byte[] EncryptCbc(byte[] plaintext, byte[] key, byte[] iv)
        {
            if (iv == null || iv.Length != 16) throw new ArgumentException("IV must be 16 bytes");
            int Nr;
            byte[] expanded = KeyExpansionGeneral(key, out Nr);
            byte[] padded = ApplyPkcs7(plaintext);
            byte[] output = new byte[padded.Length];
            byte[] prev = new byte[16];
            Array.Copy(iv, prev, 16);

            for (int offset = 0; offset < padded.Length; offset += 16)
            {
                byte[] block = new byte[16];
                Array.Copy(padded, offset, block, 0, 16);
                for (int i = 0; i < 16; i++) block[i] ^= prev[i];
                byte[] enc = EncryptBlock(block, expanded, Nr);
                Array.Copy(enc, 0, output, offset, 16);
                Array.Copy(enc, prev, 16);
            }

            return output;
        }

        /// <summary>
        /// CBC decrypt (auto-expands key and uses Nr).
        /// </summary>
        /// <param name="ciphertext"></param>
        /// <param name="key"></param>
        /// <param name="iv"></param>
        /// <returns></returns>
        /// <exception cref="ArgumentException"></exception>
        public static byte[] DecryptCbc(byte[] ciphertext, byte[] key, byte[] iv)
        {
            if (iv == null || iv.Length != 16) throw new ArgumentException("IV must be 16 bytes");
            if (ciphertext.Length % 16 != 0) throw new ArgumentException("Ciphertext length must be multiple of 16");
            int Nr;
            byte[] expanded = KeyExpansionGeneral(key, out Nr);
            byte[] output = new byte[ciphertext.Length];
            byte[] prev = new byte[16];
            Array.Copy(iv, prev, 16);

            for (int offset = 0; offset < ciphertext.Length; offset += 16)
            {
                byte[] block = new byte[16];
                Array.Copy(ciphertext, offset, block, 0, 16);
                byte[] dec = DecryptBlock(block, expanded, Nr);
                for (int i = 0; i < 16; i++) output[offset + i] = (byte)(dec[i] ^ prev[i]);
                Array.Copy(block, prev, 16);
            }

            return RemovePkcs7(output);
        }
    }

    /*
     * KeyExpansionGeneral(byte[] key, out int Nr) — expande chave para 128/192/256 e retorna Nr.
     * EncryptBlock / DecryptBlock agora recebem Nr (número de rodadas) e funcionam com a key schedule gerada.
     * EncryptCbc / DecryptCbc também usam a função genérica de expansão e suportam chaves de 16/24/32 bytes.
     * Mantive PKCS7 para CBC.
     * Mantive comentários explicativos
    */
}