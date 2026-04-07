using System;

namespace Aes
{
    public static class AesEngine
    {
        public static byte[] Decrypt(byte[] cipher, Key key)
        {
            State state = new State(cipher);

            int nk = key.size / 4;
            int nr = nk + 6;

            // initial
            state.AddRoundKey(key, nr);

            for (int round = nr - 1; round >= 1; round--)
            {
                state.InvShiftRows();
                state.InvSubBytes();
                state.AddRoundKey(key, round);
                state.InvMixColumns();
            }

            state.InvShiftRows();
            state.InvSubBytes();
            state.AddRoundKey(key, 0);

            return state.GetBytes();
        }
    }
}
