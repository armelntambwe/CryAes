using System;
using System.Text;

namespace Aes
{
    public static class HexUtil
    {
        public static byte[] FromHex(string hex)
        {
            if (hex.Length % 2 != 0) throw new ArgumentException("Invalid hex string");
            byte[] data = new byte[hex.Length / 2];
            for (int i = 0; i < data.Length; i++)
            {
                data[i] = Convert.ToByte(hex.Substring(2 * i, 2), 16);
            }
            return data;
        }

        public static string ToHex(byte[] data)
        {
            StringBuilder sb = new StringBuilder(data.Length * 2);
            foreach (var b in data) sb.Append(b.ToString("X2"));
            return sb.ToString();
        }

        public static string DecryptHexBlock(string cipherHex, string keyHex)
        {
            byte[] cipher = FromHex(cipherHex);
            byte[] key = FromHex(keyHex);
            Key k = new Key(key);
            byte[] plain = AesEngine.Decrypt(cipher, k);
            return ToHex(plain);
        }
    }
}
