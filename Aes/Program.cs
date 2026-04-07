using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Aes
{
    static class Program
    {
        /// <summary>
        /// The main entry point for the application.
        /// </summary>
        [STAThread]
        static void Main(string[] args)
        {
            if ((args != null) && (args.Length >= 2))
            {
                // CLI mode: args[0]=keyHex, args[1]=cipherHex
                try
                {
                    string keyHex = args[0];
                    string cipherHex = args[1];
                    string plain = HexUtil.DecryptHexBlock(cipherHex, keyHex);
                    Console.WriteLine(plain);
                    return;
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("Error: " + ex.Message);
                    Console.Error.WriteLine("Usage: Aes.exe <keyHex> <cipherHex>");
                    return;
                }
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new FormAes());
        }
    }
}
