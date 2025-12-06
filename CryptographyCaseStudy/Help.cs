namespace CryptographyCaseStudy
{
    internal class Help
    {
        public static string ToHex(byte[] data) => BitConverter.ToString(data).Replace("-", "");
        public static byte[] FromHex(string hex)
        {
            if (hex.Length % 2 != 0) throw new ArgumentException();
            byte[] b = new byte[hex.Length / 2];
            for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(hex.Substring(2 * i, 2), 16);
            return b;
        }
    }
}
