namespace CryptographyCaseStudy
{
    internal static class TestAES
    {
        public static void TestAES_ECB()
        {
            Console.WriteLine("\n### TESTE NIST AES ECB ###");

            var tests = new[]
            {
                new {
                    Key = Help.FromHex("2b7e151628aed2a6abf7158809cf4f3c"),
                    Plain = Help.FromHex("6bc1bee22e409f96e93d7e117393172a"),
                    Expected = Help.FromHex("3ad77bb40d7a3660a89ecaf32466ef97")
                },
                new {
                    Key = Help.FromHex("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b"),
                    Plain = Help.FromHex("6bc1bee22e409f96e93d7e117393172a"),
                    Expected = Help.FromHex("bd334f1d6e45f25ff712a214571fa5cc")
                },
                new {
                    Key = Help.FromHex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
                    Plain = Help.FromHex("6bc1bee22e409f96e93d7e117393172a"),
                    Expected = Help.FromHex("f3eed1bdb5d2a03c064b5a7e3db181f8")
                }
            };

            foreach (var t in tests)
            {
                int Nr;
                byte[] expanded = AES.KeyExpansionGeneral(t.Key, out Nr);
                byte[] cipher = AES.EncryptBlock(t.Plain, expanded, Nr);

                bool ok = Help.ToHex(cipher).Equals(Help.ToHex(t.Expected), StringComparison.OrdinalIgnoreCase);

                Console.WriteLine($"TESTE AES-{t.Key.Length * 8}: " + (ok ? "✔ OK" : "❌ FALHOU"));
                if (!ok)
                {
                    Console.WriteLine("Obtido:  " + Help.ToHex(cipher));
                    Console.WriteLine("Esperado:" + Help.ToHex(t.Expected));
                }
            }
        }

        /// <summary>
        /// AES-CBC NIST.
        /// </summary>
        public static void TestAES_CBC_128()
        {
            Console.WriteLine("\n### TESTE NIST AES-128 CBC ###");

            byte[] key = Help.FromHex("2b7e151628aed2a6abf7158809cf4f3c");
            byte[] iv = Help.FromHex("000102030405060708090a0b0c0d0e0f");

            byte[] plain = Help.FromHex(
                "6bc1bee22e409f96e93d7e117393172a" +
                "ae2d8a571e03ac9c9eb76fac45af8e51" +
                "30c81c46a35ce411e5fbc1191a0a52ef" +
                "f69f2445df4f9b17ad2b417be66c3710"
            );

            byte[] expected = Help.FromHex(
                "7649abac8119b246cee98e9b12e9197d" +
                "5086cb9b507219ee95db113a917678b2" +
                "73bed6b8e3c1743b7116e69e22229516" +
                "3ff1caa1681fac09120eca307586e1a7"
            );

            byte[] cipher = AES128.EncryptCbc(plain, key, iv);

            bool ok = Help.ToHex(cipher).Equals(Help.ToHex(expected), StringComparison.OrdinalIgnoreCase);
            Console.WriteLine("CBC-128: " + (ok ? "✔ OK" : "❌ FALHOU"));

            if (!ok)
            {
                Console.WriteLine("Obtido:  " + Help.ToHex(cipher));
                Console.WriteLine("Esperado:" + Help.ToHex(expected));
            }
        }
    }

    /*
     * Se ECB 128 falhar:
        → erro em SubBytes, ShiftRows, MixColumns, AddRoundKey ou KeyExpansion.

     * Se ECB 192 / 256 falhar:
        → erro no KeyExpansion (especialmente RotWord/SubWord/Rcon).

     * Se CBC falhar mas ECB passar:
        → erro no XOR com IV ou no uso do cipher como próximo IV.

     * Se só o último bloco CBC falhar:
        → problema no PKCS7.
    */

    /* ✔ Vetor NIST AES-128 ECB (SP 800-38A, F.1)
     * KEY = 2b7e151628aed2a6abf7158809cf4f3c
     * PLAINTEXT = 6bc1bee22e409f96e93d7e117393172a
     * CIPHERTEXT = 3ad77bb40d7a3660a89ecaf32466ef97
    */

    /* ✔ Vetor NIST AES-192 ECB
     * KEY        = 8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b
     * PLAINTEXT  = 6bc1bee22e409f96e93d7e117393172a
     * CIPHERTEXT = bd334f1d6e45f25ff712a214571fa5cc
    */

    /* ✔ Vetor NIST AES-256 ECB
     * KEY        = 603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4
     * PLAINTEXT  = 6bc1bee22e409f96e93d7e117393172a
     * CIPHERTEXT = f3eed1bdb5d2a03c064b5a7e3db181f8
    */

    /* ✔ AES-128 CBC Test Vector (SP 800-38A F.2.1)
     * CBC testa as etapas:
        → XOR com IV.
        → AES(block).
        → Próxima rodada usando cipher como IV.

     * KEY =        2b7e151628aed2a6abf7158809cf4f3c
     * IV =         000102030405060708090a0b0c0d0e0f
     * PLAINTEXT =  6bc1bee22e409f96e93d7e117393172a
                    ae2d8a571e03ac9c9eb76fac45af8e51
                    30c81c46a35ce411e5fbc1191a0a52ef
                    f69f2445df4f9b17ad2b417be66c3710
     * CIPHERTEXT = 7649abac8119b246cee98e9b12e9197d
                    5086cb9b507219ee95db113a917678b2
                    73bed6b8e3c1743b7116e69e22229516
                    3ff1caa1681fac09120eca307586e1a7
    */
}
