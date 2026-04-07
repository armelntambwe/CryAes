using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Aes
{
    public class State
    {
        private const int nrofRow = 4;
        private const int nrofCol = 4;
        private byte[,] buf;
        //multiplication tables taken from http://en.wikipedia.org/wiki/Rijndael_mix_columns
        private static byte[] mul2 = {
            0x00,0x02,0x04,0x06,0x08,0x0a,0x0c,0x0e,0x10,0x12,0x14,0x16,0x18,0x1a,0x1c,0x1e,
            0x20,0x22,0x24,0x26,0x28,0x2a,0x2c,0x2e,0x30,0x32,0x34,0x36,0x38,0x3a,0x3c,0x3e,
            0x40,0x42,0x44,0x46,0x48,0x4a,0x4c,0x4e,0x50,0x52,0x54,0x56,0x58,0x5a,0x5c,0x5e,
            0x60,0x62,0x64,0x66,0x68,0x6a,0x6c,0x6e,0x70,0x72,0x74,0x76,0x78,0x7a,0x7c,0x7e,
            0x80,0x82,0x84,0x86,0x88,0x8a,0x8c,0x8e,0x90,0x92,0x94,0x96,0x98,0x9a,0x9c,0x9e,
            0xa0,0xa2,0xa4,0xa6,0xa8,0xaa,0xac,0xae,0xb0,0xb2,0xb4,0xb6,0xb8,0xba,0xbc,0xbe,
            0xc0,0xc2,0xc4,0xc6,0xc8,0xca,0xcc,0xce,0xd0,0xd2,0xd4,0xd6,0xd8,0xda,0xdc,0xde,
            0xe0,0xe2,0xe4,0xe6,0xe8,0xea,0xec,0xee,0xf0,0xf2,0xf4,0xf6,0xf8,0xfa,0xfc,0xfe,
            0x1b,0x19,0x1f,0x1d,0x13,0x11,0x17,0x15,0x0b,0x09,0x0f,0x0d,0x03,0x01,0x07,0x05,
            0x3b,0x39,0x3f,0x3d,0x33,0x31,0x37,0x35,0x2b,0x29,0x2f,0x2d,0x23,0x21,0x27,0x25,
            0x5b,0x59,0x5f,0x5d,0x53,0x51,0x57,0x55,0x4b,0x49,0x4f,0x4d,0x43,0x41,0x47,0x45,
            0x7b,0x79,0x7f,0x7d,0x73,0x71,0x77,0x75,0x6b,0x69,0x6f,0x6d,0x63,0x61,0x67,0x65,
            0x9b,0x99,0x9f,0x9d,0x93,0x91,0x97,0x95,0x8b,0x89,0x8f,0x8d,0x83,0x81,0x87,0x85,
            0xbb,0xb9,0xbf,0xbd,0xb3,0xb1,0xb7,0xb5,0xab,0xa9,0xaf,0xad,0xa3,0xa1,0xa7,0xa5,
            0xdb,0xd9,0xdf,0xdd,0xd3,0xd1,0xd7,0xd5,0xcb,0xc9,0xcf,0xcd,0xc3,0xc1,0xc7,0xc5,
            0xfb,0xf9,0xff,0xfd,0xf3,0xf1,0xf7,0xf5,0xeb,0xe9,0xef,0xed,0xe3,0xe1,0xe7,0xe5
        };

        private static byte[] mul3 = {
            0x00,0x03,0x06,0x05,0x0c,0x0f,0x0a,0x09,0x18,0x1b,0x1e,0x1d,0x14,0x17,0x12,0x11,
            0x30,0x33,0x36,0x35,0x3c,0x3f,0x3a,0x39,0x28,0x2b,0x2e,0x2d,0x24,0x27,0x22,0x21,
            0x60,0x63,0x66,0x65,0x6c,0x6f,0x6a,0x69,0x78,0x7b,0x7e,0x7d,0x74,0x77,0x72,0x71,
            0x50,0x53,0x56,0x55,0x5c,0x5f,0x5a,0x59,0x48,0x4b,0x4e,0x4d,0x44,0x47,0x42,0x41,
            0xc0,0xc3,0xc6,0xc5,0xcc,0xcf,0xca,0xc9,0xd8,0xdb,0xde,0xdd,0xd4,0xd7,0xd2,0xd1,
            0xf0,0xf3,0xf6,0xf5,0xfc,0xff,0xfa,0xf9,0xe8,0xeb,0xee,0xed,0xe4,0xe7,0xe2,0xe1,
            0xa0,0xa3,0xa6,0xa5,0xac,0xaf,0xaa,0xa9,0xb8,0xbb,0xbe,0xbd,0xb4,0xb7,0xb2,0xb1,
            0x90,0x93,0x96,0x95,0x9c,0x9f,0x9a,0x99,0x88,0x8b,0x8e,0x8d,0x84,0x87,0x82,0x81,
            0x9b,0x98,0x9d,0x9e,0x97,0x94,0x91,0x92,0x83,0x80,0x85,0x86,0x8f,0x8c,0x89,0x8a,
            0xab,0xa8,0xad,0xae,0xa7,0xa4,0xa1,0xa2,0xb3,0xb0,0xb5,0xb6,0xbf,0xbc,0xb9,0xba,
            0xfb,0xf8,0xfd,0xfe,0xf7,0xf4,0xf1,0xf2,0xe3,0xe0,0xe5,0xe6,0xef,0xec,0xe9,0xea,
            0xcb,0xc8,0xcd,0xce,0xc7,0xc4,0xc1,0xc2,0xd3,0xd0,0xd5,0xd6,0xdf,0xdc,0xd9,0xda,
            0x5b,0x58,0x5d,0x5e,0x57,0x54,0x51,0x52,0x43,0x40,0x45,0x46,0x4f,0x4c,0x49,0x4a,
            0x6b,0x68,0x6d,0x6e,0x67,0x64,0x61,0x62,0x73,0x70,0x75,0x76,0x7f,0x7c,0x79,0x7a,
            0x3b,0x38,0x3d,0x3e,0x37,0x34,0x31,0x32,0x23,0x20,0x25,0x26,0x2f,0x2c,0x29,0x2a,
            0x0b,0x08,0x0d,0x0e,0x07,0x04,0x01,0x02,0x13,0x10,0x15,0x16,0x1f,0x1c,0x19,0x1a
        };

        private static byte[] mul09 = {
        };

        private static byte[] mul11 = {
        };

        private static byte[] mul13 = {
        };

        private static byte[] mul14 = {
        };

        static State()
        {
            mul09 = new byte[256];
            mul11 = new byte[256];
            mul13 = new byte[256];
            mul14 = new byte[256];
            for (int i = 0; i < 256; i++)
            {
                byte v = (byte)i;
                mul09[i] = gmulStatic(0x09, v);
                mul11[i] = gmulStatic(0x0b, v);
                mul13[i] = gmulStatic(0x0d, v);
                mul14[i] = gmulStatic(0x0e, v);
            }
        }

        private static byte gmulStatic(byte a, byte b)
        {
            byte p = 0;
            byte hiBitSet;
            for (int i = 0; i < 8; i++)
            {
                if ((b & 1) != 0)
                    p ^= a;

                hiBitSet = (byte)(a & 0x80);
                a <<= 1;
                if (hiBitSet != 0)
                    a ^= 0x1b;

                b >>= 1;
            }
            return p;
        }


        private State()
        {
            buf = new byte[nrofRow, nrofCol];
            for (int r = 0; r < nrofRow; r++)
            {
                for (int c = 0; c < nrofCol; c++)
                {
                    buf[r, c] = 0;
                }
            }
        }

        public State(byte[] b)
        {
            buf = new byte[nrofRow, nrofCol];
            for (int r = 0; r < nrofRow; r++)
            {
                for (int c = 0; c < nrofCol; c++)
                {
                    buf[r, c] = b[r + (nrofRow * c)];
                }
            }
        }

        public State subBytes()
        {
            State s = new State();

            for (int r = 0; r < nrofRow; r++)
            {
                for (int c = 0; c < nrofCol; c++)
                {
                    s.buf[r, c] = Sbox.sbox[buf[r, c]];
                    //Console.Out.WriteLine("state[" + r + "," + c + "]=" + buf[r, c] + " --> " + s.buf[r, c]);
                }
            }
            return (s);
        }

        public State shiftRows()
        {
            State s = new State();

            for (int r = 0; r < nrofRow; r++)
            {
                for (int c = 0; c < nrofCol; c++)
                {
                    s.buf[r, c] = buf[r, (r + c) % 4];
                    //Console.Out.WriteLine("state[" + r + "," + c + "]=" + s.buf[r, c]);
                }
            }
            return (s);
        }

        public State mixColumns()
        {
            State s = new State();
            for (int c = 0; c < nrofCol; c++)
            {
                s.buf[0, c] = (byte)(mul2[buf[0, c]] ^ mul3[buf[1, c]] ^      buf[2, c]  ^      buf[3, c]);
                s.buf[1, c] = (byte)(     buf[0, c]  ^ mul2[buf[1, c]] ^ mul3[buf[2, c]] ^      buf[3, c]);
                s.buf[2, c] = (byte)(     buf[0, c]  ^      buf[1, c]  ^ mul2[buf[2, c]] ^ mul3[buf[3, c]]);
                s.buf[3, c] = (byte)(mul3[buf[0, c]] ^      buf[1, c]  ^      buf[2, c]  ^ mul2[buf[3, c]]);
            }
            return (s);
        }

        public State subBytesInv()
        {
            State s = new State();
            for (int r = 0; r < nrofRow; r++)
            {
                for (int c = 0; c < nrofCol; c++)
                {
                    s.buf[r, c] = Sbox.invsbox[buf[r, c]];
                }
            }
            return (s);
        }

        public State shiftRowsInv()
        {
            State s = new State();

            for (int r = 0; r < nrofRow; r++)
            {
                for (int c = 0; c < nrofCol; c++)
                {
                    int srcCol = (c - r) % 4;
                    if (srcCol < 0) srcCol += 4;
                    s.buf[r, c] = buf[r, srcCol];
                }
            }
            return (s);
        }

        public State mixColumnsInv()
        {
            State s = new State();
            for (int c = 0; c < nrofCol; c++)
            {
                byte a0 = buf[0, c];
                byte a1 = buf[1, c];
                byte a2 = buf[2, c];
                byte a3 = buf[3, c];

                s.buf[0, c] = (byte)(mul14[a0] ^ mul11[a1] ^ mul13[a2] ^ mul09[a3]);
                s.buf[1, c] = (byte)(mul09[a0] ^ mul14[a1] ^ mul11[a2] ^ mul13[a3]);
                s.buf[2, c] = (byte)(mul13[a0] ^ mul09[a1] ^ mul14[a2] ^ mul11[a3]);
                s.buf[3, c] = (byte)(mul11[a0] ^ mul13[a1] ^ mul09[a2] ^ mul14[a3]);
            }
            return (s);
        }

        public State addRoundKey(Key key, int round)
        {
            State s = new State();
            for (int c = 0; c < nrofCol; c++)
            {
                for (int r = 0; r < nrofRow; r++)
                {
                    s.buf[r, c] = (byte)(buf[r, c] ^ key.w[r, c + 4 * round]);
                    //Console.Out.WriteLine("state[" + r + "," + c + "]=" + buf[r, c] + " XOR " + key.w[r, c + 4 * round] + " = " + s.buf[r, c]);
                }
            }
            return (s);
        }

        // Convenience method matching casing used by FormAes.Decrypt
        // Modifies this state in-place by applying the round key for the given round.
        public void AddRoundKey(Key key, int round)
        {
            State s = addRoundKey(key, round);
            for (int r = 0; r < nrofRow; r++)
            {
                for (int c = 0; c < nrofCol; c++)
                {
                    buf[r, c] = s.buf[r, c];
                }
            }
        }

        // Return the state as a byte array in the same ordering as the constructor expects
        public byte[] GetBytes()
        {
            byte[] b = new byte[nrofRow * nrofCol];
            for (int c = 0; c < nrofCol; c++)
            {
                for (int r = 0; r < nrofRow; r++)
                {
                    b[r + (nrofRow * c)] = buf[r, c];
                }
            }
            return b;
        }

        public string ToMatrixString()
        {
            string s = "";
            for (int i = 0; i < buf.GetLength(0); i++)
            {
                for (int j = 0; j < buf.GetLength(1); j++)
                {
                    s += buf[i, j].ToString("X2") + " ";
                }
                s += "\n";
            }
            return (s);
        }

        public override string ToString()
        {
            string s = "";
            for (int i = 0; i < buf.GetLength(1); i++)
            {
                for (int j = 0; j < buf.GetLength(0); j++)
                {
                    s += buf[j, i].ToString("X2") + "";
                }
            }
            return (s);
        }

        public void InvSubBytes()
        {
            applyInvSubBytes();

            void applyInvSubBytes()
            {
                for (int i = 0; i < nrofRow; i++)
                {
                    for (int j = 0; j < nrofCol; j++)
                    {
                        buf[i, j] = Sbox.invsbox[buf[i, j]];
                    }
                }
            }
        }

        public void InvShiftRows()
        {
            byte temp;

            // Row 1 → décalage à droite de 1
            temp = buf[1, 3];
            buf[1, 3] = buf[1, 2];
            buf[1, 2] = buf[1, 1];
            buf[1, 1] = buf[1, 0];
            buf[1, 0] = temp;

            // Row 2 → décalage à droite de 2
            byte temp1 = buf[2, 0];
            byte temp2 = buf[2, 1];
            buf[2, 0] = buf[2, 2];
            buf[2, 1] = buf[2, 3];
            buf[2, 2] = temp1;
            buf[2, 3] = temp2;

            // Row 3 → décalage à droite de 3 (équivalent à décalage à gauche de 1)
            temp = buf[3, 0];
            buf[3, 0] = buf[3, 1];
            buf[3, 1] = buf[3, 2];
            buf[3, 2] = buf[3, 3];
            buf[3, 3] = temp;
        }

        public void InvMixColumns()
        {
            for (int c = 0; c < nrofCol; c++)
            {
                byte s0 = buf[0, c];
                byte s1 = buf[1, c];
                byte s2 = buf[2, c];
                byte s3 = buf[3, c];

                buf[0, c] = (byte)(gmul(0x0e, s0) ^ gmul(0x0b, s1) ^ gmul(0x0d, s2) ^ gmul(0x09, s3));
                buf[1, c] = (byte)(gmul(0x09, s0) ^ gmul(0x0e, s1) ^ gmul(0x0b, s2) ^ gmul(0x0d, s3));
                buf[2, c] = (byte)(gmul(0x0d, s0) ^ gmul(0x09, s1) ^ gmul(0x0e, s2) ^ gmul(0x0b, s3));
                buf[3, c] = (byte)(gmul(0x0b, s0) ^ gmul(0x0d, s1) ^ gmul(0x09, s2) ^ gmul(0x0e, s3));
            }
        }

        private byte gmul(byte a, byte b)
        {
            byte p = 0;
            byte hiBitSet;
            for (int i = 0; i < 8; i++)
            {
                if ((b & 1) != 0)
                    p ^= a;

                hiBitSet = (byte)(a & 0x80);
                a <<= 1;
                if (hiBitSet != 0)
                    a ^= 0x1b;

                b >>= 1;
            }
            return p;
        }
    }

}

