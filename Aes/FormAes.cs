using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Data;
using System.Drawing;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace Aes
{
    public partial class FormAes : Form
    {
        public FormAes()
        {
            InitializeComponent();
        }

        private byte[] readHexString(string s)
        {
            if (string.IsNullOrWhiteSpace(s))
                throw new ArgumentException("La clé hex fournie est vide.", nameof(s));

            s = s.Trim();
            if ((s.Length % 2) != 0)
                throw new ArgumentException("La chaîne hex doit avoir un nombre pair de caractères.", nameof(s));

            if (!System.Text.RegularExpressions.Regex.IsMatch(s, @"\A[0-9A-Fa-f]+\z"))
                throw new ArgumentException("La chaîne contient des caractères non hexadécimaux.", nameof(s));

            int size = s.Length / 2;
            if (size != 16 && size != 24 && size != 32)
                throw new ArgumentException("Taille de clé invalide. Attendu 16, 24 ou 32 octets.", nameof(s));

            var result = new byte[size];
            for (int i = 0; i < size; i++)
            {
                result[i] = Convert.ToByte(s.Substring(2 * i, 2), 16);
            }
            return result;
        }

        private byte[] readAsciiString(string s)
        {
            byte[] b = new byte[s.Length];
            b = System.Text.ASCIIEncoding.ASCII.GetBytes(s);
            return (b);
        }

        private byte[] GetKeyFromUserInput(string text, int desiredKeyBytes = 16)
        {
            // si c'est hex, on lira avec readHexString (qui jette en cas d'erreur)
            if (Regex.IsMatch(text.Trim(), @"\A[0-9A-Fa-f]+\z"))
                return readHexString(text);

            // sinon, traiter comme passphrase : dérivation PBKDF2
            byte[] salt = Encoding.UTF8.GetBytes("fixed-or-better-random-salt"); // préférence : salt par utilisateur
            using (var derive = new Rfc2898DeriveBytes(text, salt, 100_000, HashAlgorithmName.SHA256))
            {
                return derive.GetBytes(desiredKeyBytes); // 16/24/32 selon l'AES visé
            }
        }

        private void btnTest_Click(object sender, EventArgs e)
        {
            byte[] inputKey;
            try
            {
                inputKey = GetKeyFromUserInput(tbKey.Text, 16); // ou 16/24/32 selon option UI
            }
            catch (ArgumentException ex)
            {
                MessageBox.Show(ex.Message, "Clé invalide", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            Key key = new Key(inputKey);
            Console.Out.WriteLine("\nkey:\n" + key);

            byte[] inputPlain = readAsciiString(tbPlain.Text);
            State inputState = new State(inputPlain);
            Console.Out.WriteLine("state:\n" + inputState.ToMatrixString());
        }
        public byte[] Decrypt(byte[] cipher, Key key)
        {
            return AesEngine.Decrypt(cipher, key);
        }

        private void btnEncrypt_Click(object sender, EventArgs e)
        {
            byte[] key;
            // Ajout de la gestion du chiffrement
            try
            {
                key = GetKeyFromUserInput(tbKey.Text, 16);
            }
            catch (ArgumentException ex)
            {
                MessageBox.Show(ex.Message, "Clé invalide", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            byte[] plain = System.Text.Encoding.ASCII.GetBytes(tbPlain.Text ?? string.Empty);
            if (plain.Length != 16)
            {
                MessageBox.Show("Le texte en clair doit faire exactement 16 octets.", "Taille invalide", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            byte[] cipher = AesEcbUtil.EncryptBlock(plain, key);
            var tbHex = FindTextBox("tbCipherHex");
            var tbAscii = FindTextBox("tbCipherAscii");
            if (tbHex == null || tbAscii == null)
            {
                MessageBox.Show("Contrôles tbCipherHex / tbCipherAscii manquants dans la Form.", "UI manquante", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            tbHex.Text = HexUtil.ToHex(cipher);
            tbAscii.Text = System.Text.Encoding.ASCII.GetString(cipher);
        }

        private void btnDecrypt_Click(object sender, EventArgs e)
        {
            byte[] key;
            // Ajout de la gestion du déchiffrement
            try
            {
                key = GetKeyFromUserInput(tbKey.Text, 16);
            }
            catch (ArgumentException ex)
            {
                MessageBox.Show(ex.Message, "Clé invalide", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            var tbHex = FindTextBox("tbCipherHex");
            var tbAscii = FindTextBox("tbCipherAscii");
            if (tbHex == null || tbAscii == null)
            {
                MessageBox.Show("Contrôles tbCipherHex / tbCipherAscii manquants dans la Form.", "UI manquante", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            string cipherHex = tbHex.Text?.Trim();
            if (string.IsNullOrWhiteSpace(cipherHex))
            {
                MessageBox.Show("Entrez le texte chiffré en hex.", "Donnée manquante", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            byte[] cipher;
            try
            {
                cipher = HexUtil.FromHex(cipherHex);
            }
            catch (Exception)
            {
                MessageBox.Show("Hex invalide.", "Format invalide", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            if (cipher.Length != 16)
            {
                MessageBox.Show("Le bloc chiffré doit faire 16 octets.", "Taille invalide", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            byte[] plain = AesEcbUtil.DecryptBlock(cipher, key);
            tbAscii.Text = System.Text.Encoding.ASCII.GetString(plain);
            tbPlain.Text = System.Text.Encoding.ASCII.GetString(plain);
        }

        private TextBox FindTextBox(string name)
        {
            var found = this.Controls.Find(name, true);
            if (found.Length == 0) return null;
            return found[0] as TextBox;
        }
    }

    public static class AesEcbUtil
    {
        public static byte[] EncryptBlock(byte[] plainBlock, byte[] key128)
        {
            if (plainBlock == null) throw new ArgumentNullException(nameof(plainBlock));
            if (key128 == null) throw new ArgumentNullException(nameof(key128));
            if (plainBlock.Length != 16) throw new ArgumentException("Le bloc en clair doit faire 16 octets.", nameof(plainBlock));
            if (key128.Length != 16) throw new ArgumentException("La clé doit faire 16 octets (128 bits).", nameof(key128));

            using (var aes = System.Security.Cryptography.Aes.Create())
            {
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = key128;
                using (var encryptor = aes.CreateEncryptor())
                {
                    return encryptor.TransformFinalBlock(plainBlock, 0, plainBlock.Length);
                }
            }
        }

        public static byte[] DecryptBlock(byte[] cipherBlock, byte[] key128)
        {
            if (cipherBlock == null) throw new ArgumentNullException(nameof(cipherBlock));
            if (key128 == null) throw new ArgumentNullException(nameof(key128));
            if (cipherBlock.Length != 16) throw new ArgumentException("Le bloc chiffré doit faire 16 octets.", nameof(cipherBlock));
            if (key128.Length != 16) throw new ArgumentException("La clé doit faire 16 octets (128 bits).", nameof(key128));

            using (var aes = System.Security.Cryptography.Aes.Create())
            {
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.None;
                aes.Key = key128;
                using (var decryptor = aes.CreateDecryptor())
                {
                    return decryptor.TransformFinalBlock(cipherBlock, 0, cipherBlock.Length);
                }
            }
        }
    }
}
