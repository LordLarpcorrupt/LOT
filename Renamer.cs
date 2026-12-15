using System.Security.Cryptography;
using System.Text;

namespace LuaObfuscationTech;

// Renames symbols bound by generated Lua/Luau code.  This is intentionally not
// a blind identifier replacement: globals, strings, property names and keys
// that are part of the VM's serialized data contract must not be changed.
internal static class Renamer {
    private readonly record struct Token(string Text, bool Id, bool Number);

    private static readonly HashSet<string> Keywords = new(StringComparer.Ordinal) {
        "and", "break", "const", "continue", "do", "else", "elseif", "end",
        "export", "false", "for", "function", "goto", "if", "in", "local",
        "nil", "not", "or", "repeat", "return", "then", "true", "type",
        "until", "while"
    };
    private static readonly HashSet<string> Globals = new(StringComparer.Ordinal) {
        "_G", "_ENV", "assert", "bit32", "collectgarbage", "coroutine",
        "debug", "error", "getfenv", "getmetatable", "ipairs", "load", "loadstring",
        "math", "next", "os", "pairs", "pcall", "print", "rawequal", "rawget",
        "rawlen", "rawset", "require", "select", "setfenv", "setmetatable",
        "string", "table", "tonumber", "tostring", "type", "unpack", "utf8",
        "warn", "xpcall", "game", "workspace", "script", "getgenv", "task",
        "Instance", "Vector3", "CFrame", "Enum", "UDim", "UDim2", "Color3",
        "Random", "self"
    };

    private static bool Start(char c) => char.IsAsciiLetter(c) || c == '_';
    private static bool Part(char c) => char.IsAsciiLetterOrDigit(c) || c == '_';

    private static List<Token> Lex(string s) {
        var t = new List<Token>();
        for(int i = 0; i < s.Length;) {
            char c = s[i];
            if(char.IsWhiteSpace(c)) { i++; continue; }
            if(c == '-' && i + 1 < s.Length && s[i + 1] == '-') {
                i += 2;
                if(i < s.Length && LongBracket(s, i, out int width, out string closing)) {
                    int end = s.IndexOf(closing, i + width, StringComparison.Ordinal);
                    if(end < 0) throw new InvalidOperationException("Unclosed Lua long comment");
                    i = end + closing.Length;
                } else while(i < s.Length && s[i] != '\n') i++;
                continue;
            }
            int start = i;
            if(c == '"' || c == '\'') {
                i++;
                bool ended = false;
                while(i < s.Length) {
                    if(s[i] == '\\') { i = Math.Min(s.Length, i + 2); continue; }
                    if(s[i++] == c) { ended = true; break; }
                }
                if(!ended) throw new InvalidOperationException("Unclosed Lua quoted literal");
                t.Add(new(s[start..i], false, false));
                continue;
            }
            if(c == '[' && LongBracket(s, i, out int length, out string closingLiteral)) {
                int end = s.IndexOf(closingLiteral, i + length, StringComparison.Ordinal);
                if(end < 0) throw new InvalidOperationException("Unclosed Lua long literal");
                i = end + closingLiteral.Length;
                t.Add(new(s[start..i], false, false));
                continue;
            }
            if(Start(c)) {
                i++;
                while(i < s.Length && Part(s[i])) i++;
                t.Add(new(s[start..i], true, false));
                continue;
            }
            if(char.IsAsciiDigit(c)) {
                i++;
                if(c == '0' && i < s.Length && (s[i] == 'x' || s[i] == 'X')) {
                    i++;
                    while(i < s.Length && (char.IsAsciiDigit(s[i]) ||
                          s[i] is >= 'a' and <= 'f' or >= 'A' and <= 'F')) i++;
                } else {
                    while(i < s.Length && char.IsAsciiDigit(s[i])) i++;
                    if(i < s.Length && s[i] == '.' && (i + 1 >= s.Length || s[i + 1] != '.')) {
                        i++;
                        while(i < s.Length && char.IsAsciiDigit(s[i])) i++;
                    }
                    if(i < s.Length && (s[i] == 'e' || s[i] == 'E')) {
                        int exponent = i++;
                        if(i < s.Length && (s[i] == '+' || s[i] == '-')) i++;
                        int digits = i;
                        while(i < s.Length && char.IsAsciiDigit(s[i])) i++;
                        if(i == digits) i = exponent;
                    }
                }
                t.Add(new(s[start..i], false, true));
                continue;
            }
            if(c == '.' && i + 1 < s.Length && s[i + 1] == '.')
                i += i + 2 < s.Length && s[i + 2] == '.' ? 3 : 2;
            else if(i + 1 < s.Length && s.Substring(i, 2) is "==" or "~=" or "<=" or ">=" or "//" or "::" or "->")
                i += 2;
            else i++;
            t.Add(new(s[start..i], false, false));
        }
        return t;
    }

    private static bool LongBracket(string s, int i, out int width, out string closing) {
        width = 0; closing = "";
        if(i >= s.Length || s[i] != '[') return false;
        int j = i + 1;
        while(j < s.Length && s[j] == '=') j++;
        if(j == s.Length || s[j] != '[') return false;
        width = j - i + 1;
        closing = "]" + new string('=', j - i - 1) + "]";
        return true;
    }

    private static string Text(IReadOnlyList<Token> tokens, int index) =>
        index >= 0 && index < tokens.Count ? tokens[index].Text : "";

    private static bool IsBindable(Token t) => t.Id && !Keywords.Contains(t.Text) && !Globals.Contains(t.Text);

    private static HashSet<string> FindBindings(IReadOnlyList<Token> t) {
        var result = new HashSet<string>(StringComparer.Ordinal);
        for(int i = 0; i < t.Count; i++) {
            if(Text(t, i) is "local" or "const") {
                int p = i + 1;
                if(Text(t, p) == "function") p++;
                while(p < t.Count && IsBindable(t[p])) {
                    result.Add(t[p].Text);
                    p++;
                    if(Text(t, p) != ",") break;
                    p++;
                }
            }
            if(Text(t, i) == "function") {
                // Scan the declarator (global function, table method or anonymous
                // function) and collect explicit parameters only.
                int p = i + 1;
                while(p < t.Count && Text(t, p) != "(" &&
                      Text(t, p) != "end" && p - i < 28) p++;
                if(Text(t, p) != "(") continue;
                p++;
                while(p < t.Count && Text(t, p) != ")") {
                    if(IsBindable(t[p])) result.Add(t[p].Text);
                    if(Text(t, p) != "," && Text(t, p + 1) != ",") {
                        // Optional Luau annotations are never silently renamed.
                        if(Text(t, p + 1) == ":") break;
                    }
                    p++;
                }
            }
            if(Text(t, i) == "for") {
                // Numeric and generic for bindings (`for a=`, `for a,b in`).
                int p = i + 1;
                var loopNames = new List<string>();
                while(p < t.Count && IsBindable(t[p])) {
                    loopNames.Add(t[p].Text);
                    p++;
                    if(Text(t, p) != ",") break;
                    p++;
                }
                if(Text(t, p) is "=" or "in")
                    foreach(string name in loopNames) result.Add(name);
            }
        }
        return result;
    }

    // Candidates use letters exclusively (a-z, aa-zz, ...); each build starts
    // at a randomized offset. Avoid EVERY existing word to prevent accidental
    // capture of globals, fields, method names and table keys.
    private static string Alpha(int index) {
        var chars = new StringBuilder();
        int x = index;
        do {
            chars.Insert(0, (char)('a' + x % 26));
            x = x / 26 - 1;
        } while(x >= 0);
        return chars.ToString();
    }

    private static bool NeedsSpace(Token a, Token b) {
        if((a.Id || a.Number) && (b.Id || b.Number)) return true;
        if(a.Text == "-" && b.Text == "-") return true;
        if(a.Text == "." && b.Text == ".") return true;
        if(a.Text == "/" && b.Text == "/") return true;
        if(a.Text == "[" && (b.Text == "[" || b.Text == "=")) return true;
        if(a.Text is "=" or "<" or ">" or "~" && b.Text == "=") return true;
        if(a.Text == ":" && b.Text == ":") return true;
        if(a.Text == "end" && b.Text == "function") return true;
        if(a.Text == "then" && b.Text == "function") return true;
        if(a.Text == "do" && b.Text == "function") return true;
        return false;
    }

    internal static string Rename(string source) {
        var toks = Lex(source);
        var names = FindBindings(toks);
        if(names.Count == 0) return source;
        var reserved = new HashSet<string>(StringComparer.Ordinal);
        foreach(var t in toks) if(t.Id) reserved.Add(t.Text);
        reserved.UnionWith(Keywords);
        reserved.UnionWith(Globals);
        var renamed = new Dictionary<string, string>(StringComparer.Ordinal);
        int start = RandomNumberGenerator.GetInt32(26);
        int next = start;
        foreach(var name in names.OrderBy(x => x, StringComparer.Ordinal)) {
            string candidate;
            do { candidate = Alpha(next++); } while(reserved.Contains(candidate));
            reserved.Add(candidate);
            renamed[name] = candidate;
        }
        var output = new StringBuilder(source.Length);
        Token? previous = null;
        int braces = 0;
        for(int i = 0; i < toks.Count; i++) {
            Token tok = toks[i];
            if(tok.Id && renamed.TryGetValue(tok.Text, out string? name)) {
                string prior = Text(toks, i - 1);
                string nextToken = Text(toks, i + 1);
                bool field = prior is "." or ":";
                bool key = nextToken == "=" && braces > 0 && prior is "{" or ",";
                bool label = prior is "::" or "goto" || nextToken == "::";
                if(!field && !key && !label) tok = tok with { Text = name };
            }
            if(previous is Token p && NeedsSpace(p, tok)) output.Append(' ');
            output.Append(tok.Text);
            previous = tok;
            if(tok.Text == "{") braces++;
            if(tok.Text == "}") braces--;
        }
        return output.ToString();
    }
}
