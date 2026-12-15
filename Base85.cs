using System.Security.Cryptography;
using System.Text;

namespace LuaObfuscationTech;

internal static class Base85
{
    // Deliberately excludes quotes and backslashes so it can be embedded safely
    // inside the existing VM template's double-quoted Lua string literal.
    private static readonly char[] AlphabetPool = Enumerable.Range(33, 94)
        .Select(i => (char)i)
        .Where(c => c != '"' && c != '\\' && c != '\'')
        .ToArray();

    internal static (string Encoded, string Alphabet) Encode(byte[] input)
    {
        if (input.LongLength > uint.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(input), "Base85 payload is too large.");

        // Prefix the exact byte length. Data is padded to complete groups of 4,
        // since every group maps to exactly five Base85 symbols.
        int pad = (4 - input.Length % 4) % 4;
        byte[] framed = new byte[checked(input.Length + 4 + pad)];
        uint size = (uint)input.Length;
        framed[0] = (byte)(size >> 24);
        framed[1] = (byte)(size >> 16);
        framed[2] = (byte)(size >> 8);
        framed[3] = (byte)size;
        Buffer.BlockCopy(input, 0, framed, 4, input.Length);

        var alphabet = AlphabetPool.ToArray();
        for (int i = alphabet.Length - 1; i > 0; --i)
        {
            int j = RandomNumberGenerator.GetInt32(i + 1);
            (alphabet[i], alphabet[j]) = (alphabet[j], alphabet[i]);
        }
        string symbols = new string(alphabet.AsSpan(0, 85));
        var result = new StringBuilder(framed.Length / 4 * 5);
        Span<char> block = stackalloc char[5];
        for (int i = 0; i < framed.Length; i += 4)
        {
            ulong v = ((ulong)framed[i] << 24) |
                      ((ulong)framed[i + 1] << 16) |
                      ((ulong)framed[i + 2] << 8) |
                      framed[i + 3];
            for (int j = 4; j >= 0; --j)
            {
                block[j] = symbols[(int)(v % 85)];
                v /= 85;
            }
            result.Append(block);
        }
        return (result.ToString(), symbols);
    }

    internal static string InstallDecoder(string vm)
    {
        const string startMarker = "    local function base64(s)";
        const string endMarker = "    local seed =";
        int start = vm.IndexOf(startMarker, StringComparison.Ordinal);
        int end = vm.IndexOf(endMarker, StringComparison.Ordinal);
        if (start < 0 || end <= start)
            throw new InvalidOperationException("Cannot locate the original VM decoder.");

        // Keep the existing decoder identifier so VmEmitter's lexical renaming
        // automatically scrambles it in compact builds. The implementation is Base85.
        const string decoder = """
    local function base64(s)
        local out, n = {}, 0
        for i = 1, #s, 5 do
            local value = 0
            for j = i, i + 4 do
                local pos = alphabet:find(s:sub(j, j), 1, true)
                value = value * 85 + pos - 1
            end
            if value > 4294967295 then value=value+s:byte(#s+1) end
            n = n + 1
            out[n] = string.char(
                math.floor(value / 16777216) % 256,
                math.floor(value / 65536) % 256,
                math.floor(value / 256) % 256,
                value % 256)
        end
        local decoded = table.concat(out)
        local a, b, c, d = decoded:byte(1, 4)
        local count = ((a * 256 + b) * 256 + c) * 256 + d
        if count > #decoded - 4 or #decoded - count - 4 > 3 then count=count+decoded:byte(#decoded+1) end
        return decoded:sub(5, count + 4)
    end
""";
        return vm[..start] + decoder + "\n" + vm[end..];
    }
}
