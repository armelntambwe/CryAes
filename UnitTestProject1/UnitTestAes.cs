using System;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Aes;

namespace UnitTestProject
{
    [TestClass]
    public class UnitTestAes
    {
        [TestMethod]
        public void TestSubBytes()
        {
            //test vector: according to Caspar Schellekes
            string s = "12345689abcdefgh";
            byte[] expectedStateData = { 0xc7, 0x23, 0xc3, 0x18, 
                                     0x96, 0x05, 0x07, 0x12, 
                                     0xef, 0xaa, 0xfb, 0x43, 
                                     0x4d, 0x33, 0x85, 0x45 };
            State expectedState = new State(expectedStateData);
            System.Text.Encoding encoding = System.Text.Encoding.UTF8;
            byte[] inputPlain = encoding.GetBytes(s);

            State start = new State(inputPlain);

            start = start.subBytes();

            Console.Out.WriteLine("subBytes:\n" + start); 
            Assert.AreEqual(start.ToString(), expectedState.ToString());
        }

        [TestMethod]
        public void TestSubBytesInvMatchesInPlace()
        {
            string s = "12345689abcdefgh";
            System.Text.Encoding encoding = System.Text.Encoding.UTF8;
            byte[] inputPlain = encoding.GetBytes(s);

            State a = new State(inputPlain);
            State b = new State(inputPlain);

            State outA = a.subBytesInv();
            b.InvSubBytes();

            Assert.AreEqual(outA.ToString(), b.ToString());
        }

        [TestMethod]
        public void TestShiftRowsInvMatchesInPlace()
        {
            string s = "12345689abcdefgh";
            System.Text.Encoding encoding = System.Text.Encoding.UTF8;
            byte[] inputPlain = encoding.GetBytes(s);

            State a = new State(inputPlain);
            State b = new State(inputPlain);

            State outA = a.shiftRowsInv();
            b.InvShiftRows();

            Assert.AreEqual(outA.ToString(), b.ToString());
        }

        [TestMethod]
        public void TestMixColumnsInvMatchesInPlace()
        {
            string s = "12345789abcdexyz";
            System.Text.Encoding encoding = System.Text.Encoding.UTF8;
            byte[] inputPlain = encoding.GetBytes(s);

            State a = new State(inputPlain);
            State b = new State(inputPlain);

            State outA = a.mixColumnsInv();
            b.InvMixColumns();

            Assert.AreEqual(outA.ToString(), b.ToString());
        }

        [TestMethod]
        public void TestHexUtilDecrypt()
        {
            // Reuse NIST AES-128 vector
            string keyHex = "000102030405060708090A0B0C0D0E0F";
            string cipherHex = "69C4E0D86A7B0430D8CDB78070B4C55A";

            string plainHex = Aes.HexUtil.DecryptHexBlock(cipherHex, keyHex);

            Assert.AreEqual("00112233445566778899AABBCCDDEEFF", plainHex);
        }

        [TestMethod]
        public void TestFullDecrypt_AES128()
        {
            // AES-128 test vector from NIST
            // Plaintext: 00112233445566778899aabbccddeeff
            // Key: 000102030405060708090a0b0c0d0e0f
            // Ciphertext: 69c4e0d86a7b0430d8cdb78070b4c55a
            byte[] keyBytes = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f};
            byte[] cipher = {0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a};

            Key key = new Key(keyBytes);
            byte[] plain = AesEngine.Decrypt(cipher, key);

            string expectedPlainHex = "00112233445566778899AABBCCDDEEFF";
            string actualHex = BitConverter.ToString(plain).Replace("-", "");

            Assert.AreEqual(expectedPlainHex, actualHex);
        }
        [TestMethod]
        public void TestShiftRows()
        {
            string s = "12345689abcdefgh";
            byte[] expectedStateData = { 0x31, 0x36, 0x63, 0x68, 
                                         0x35, 0x62, 0x67, 0x34, 
                                         0x61, 0x66, 0x33, 0x39, 
                                         0x65, 0x32, 0x38, 0x64  };
            State expectedState = new State(expectedStateData);
            System.Text.Encoding encoding = System.Text.Encoding.UTF8;
            byte[] inputPlain = encoding.GetBytes(s);

            State start = new State(inputPlain);

            start = start.shiftRows();

            Console.Out.WriteLine("shift:\n" + start);
            Assert.AreEqual(start.ToString(), expectedState.ToString());
        }
        [TestMethod]
        public void TestMixColumns()
        {
            string s = "12345789abcdexyz";
            byte[] expectedStateData = { 0x33, 0x34, 0x39, 0x3a, 
                                         0x32, 0x2a, 0x39, 0x22, 
                                         0x63, 0x64, 0x69, 0x6a, 
                                         0x41, 0x64, 0x61, 0x5a };
            State expectedState = new State(expectedStateData);
            System.Text.Encoding encoding = System.Text.Encoding.UTF8;
            byte[] inputPlain = encoding.GetBytes(s);

            State start = new State(inputPlain);

            start = start.mixColumns();

            Console.Out.WriteLine("mix:\n" + start);
            Assert.AreEqual(start.ToString(), expectedState.ToString());
        }
        [TestMethod]
        public void TestKeyExpansion()
        {
            byte[] inputKey = { 0x11, 0x22, 0x33, 0x44, 
                                0x55, 0x66, 0x77, 0x88, 
                                0x99, 0x00, 0xaa, 0xbb, 
                                0xcc, 0xdd, 0xee, 0xff };
            string expectedKeyString = "11 55 99 CC D1 84 1D D1 1B 9F 82 53 AF 30 B2 E1 35 05 B7 56 53 56 E1 B7 E3 B5 54 E3 1B AE FA 19 07 A9 53 4A EE 47 14 5E 78 3F 2B 75 \n" +
                                       "22 66 00 DD 0A 6C 6C B1 4D 21 4D FC E4 C5 88 74 36 F3 7B 0F 11 E2 99 96 77 95 0C 9A 1F 8A 86 1C 14 9E 18 04 C5 5B 43 47 10 4B 08 4F \n" +
                                       "33 77 AA EE 25 52 F8 16 0B 59 A1 B7 30 69 C8 7F E3 8A 42 3D 26 AC EE D3 66 CA 24 F7 87 4D 69 9E EB A6 CF 51 8D 2B E4 B5 C4 EF 0B BE \n" +
                                       "44 88 BB FF 0F 87 3C C3 31 B6 8A 49 DC 6A E0 A9 24 4E AE 07 95 DB 75 72 3C E7 92 E0 2D CA 58 B8 F9 33 6B D3 2F 1C 77 A4 77 6B 1C B8 \n";

            Key key = new Key(inputKey);

            Console.Out.WriteLine("key:\n" + key);
            Assert.AreEqual(expectedKeyString, key.ToString());
        }
        [TestMethod]
        public void TestAddRoundKey0()
        {
            string s = "12345689abcdefgh";
            byte[] inputKey = { 0x11, 0x22, 0x33, 0x44, 
                                0x55, 0x66, 0x77, 0x88, 
                                0x99, 0x00, 0xaa, 0xbb, 
                                0xcc, 0xdd, 0xee, 0xff };
            byte[] expectedStateData = { 32, 16, 0, 112, 96, 80, 79, 177, 248, 98, 201, 223, 169, 187, 137, 151 };
            State expectedState = new State(expectedStateData);
            System.Text.Encoding encoding = System.Text.Encoding.UTF8;
            byte[] inputPlain = encoding.GetBytes(s);
            
            Key key = new Key(inputKey);
            State start = new State(inputPlain);
            
            start = start.addRoundKey(key, 0);

            Console.Out.WriteLine("add0:\n" + start);
            Assert.AreEqual(start.ToString(), expectedState.ToString());
        }
        [TestMethod]
        public void TestAddRoundKey7()
        {
            string s = "12345689abcdefgh";
            byte[] inputKey = { 0x11, 0x22, 0x33, 0x44, 
                                0x55, 0x66, 0x77, 0x88, 
                                0x99, 0x00, 0xaa, 0xbb, 
                                0xcc, 0xdd, 0xee, 0xff };
            byte[] expectedStateData = { 42, 45, 180, 25, 155, 188, 117, 243, 155, 228, 10, 60, 124, 122, 249, 208 };
            State expectedState = new State(expectedStateData);
            System.Text.Encoding encoding = System.Text.Encoding.UTF8;
            byte[] inputPlain = encoding.GetBytes(s);
            
            Key key = new Key(inputKey);
            State start = new State(inputPlain);
            
            start = start.addRoundKey(key, 7);

            Console.Out.WriteLine("add7:\n" + start);
            Assert.AreEqual(start.ToString(), expectedState.ToString());
        }
    }
}
