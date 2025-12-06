using System.Text;

namespace CryptographyCaseStudy
{
    internal class Program
    {
        static void Main(string[] args)
        {
            Console.WriteLine("Hello, Cryptography Case Study");
            Console.WriteLine();

            //AES128 test case!
            //AES128Test();

            //AES' test case!
            //AESTest();

            TestAES.TestAES_ECB();
            TestAES.TestAES_CBC_128();
            Console.WriteLine("\nTodos os testes concluídos.");

            Console.ReadKey();
        }

        private static void AES128Test()
        {
            // Demo keys and text
            byte[] key = Encoding.UTF8.GetBytes("0123456789ABCDEF"); // 16 bytes key (for demo only)
            byte[] iv = Encoding.UTF8.GetBytes("A1B2C3D4E5F60708"); // 16 bytes IV (demo)
            string texto = "Este é um teste de AES implementado do zero em C#.";

            Console.WriteLine("Plaintext: " + texto);
            byte[] pt = Encoding.UTF8.GetBytes(texto);

            byte[] ct = AES128.EncryptCbc(pt, key, iv);
            Console.WriteLine("Cipher (hex): " + Help.ToHex(ct));

            byte[] recovered = AES128.DecryptCbc(ct, key, iv);
            Console.WriteLine("Decrypted: " + Encoding.UTF8.GetString(recovered));
        }

        private static void AESTest()
        {
            // Demo com 128, 192 e 256 bits
            string texto = "Teste AES CBC PKCS7 - exemplo didático.";

            // AES-128
            byte[] key128 = Encoding.UTF8.GetBytes("0123456789ABCDEF"); // 16 bytes
            byte[] iv = Encoding.UTF8.GetBytes("A1B2C3D4E5F60708"); // 16 bytes (demo; na prática gere aleatório)
            Demo(key128, iv, texto);

            // AES-192
            byte[] key192 = new byte[24]; // exemplo: 24 bytes
            Array.Copy(Encoding.UTF8.GetBytes("0123456789ABCDEF01234567"), key192, 24);
            Demo(key192, iv, texto);

            // AES-256
            byte[] key256 = new byte[32];
            Array.Copy(Encoding.UTF8.GetBytes("0123456789ABCDEF0123456789ABCDEF"), key256, 32);
            Demo(key256, iv, texto);

            Console.WriteLine("\n(Observação: IV fixo aqui só para demo — gere IV aleatório por mensagem em uso real.)");
            Console.WriteLine("\n(Note: The IV is fixed here only for demo purposes — generate a random IV per message in real usage.)");
        }

        private static void Demo(byte[] key, byte[] iv, string texto)
        {
            Console.WriteLine($"\n--- Demo AES ({key.Length * 8}-bit) ---");
            Console.WriteLine("Key (hex): " + Help.ToHex(key));
            Console.WriteLine("IV  (hex): " + Help.ToHex(iv));
            Console.WriteLine("Plaintext: " + texto);

            byte[] pt = Encoding.UTF8.GetBytes(texto);
            byte[] ct = AES.EncryptCbc(pt, key, iv);
            Console.WriteLine("Cipher (hex): " + Help.ToHex(ct));

            byte[] recovered = AES.DecryptCbc(ct, key, iv);
            Console.WriteLine("Decrypted: " + Encoding.UTF8.GetString(recovered));
        }
    }
}
