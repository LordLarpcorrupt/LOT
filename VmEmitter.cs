using System.Text.RegularExpressions;
using System.Security.Cryptography;
using System.Text;

namespace LuaObfuscationTech;

// Output-only transformations. The instruction stream is independently virtualized by Compiler/Packing.
// This tokenizer never touches string literals, quoted payloads, or bracketed watermark literals.
internal static class VmEmitter {
    private readonly record struct Lexeme(string Text, bool Word, bool Numeric, bool Quoted);
    private static bool IsStart(char c) => char.IsAsciiLetter(c) || c=='_';
    private static bool IsPart(char c) => char.IsAsciiLetterOrDigit(c) || c=='_';
    private static List<Lexeme> Tokens(string source) {
        var items=new List<Lexeme>();
        for(int i=0;i<source.Length;) {
            char ch=source[i];
            if(char.IsWhiteSpace(ch)) { i++;continue; }
            if(ch=='-' && i+1<source.Length && source[i+1]=='-') {
                i+=2;
                if(i<source.Length && source[i]=='[' && TryBracket(source,i,out int op,out string close)) {
                    int end=source.IndexOf(close,i+op,StringComparison.Ordinal);
                    if(end<0)throw new InvalidOperationException("Unclosed Lua long comment in VM template");
                    i=end+close.Length;
                } else {
                    while(i<source.Length && source[i]!='\n')i++;
                }
                continue;
            }
            int start=i;
            if(ch=='"'||ch=='\'') {
                char quote=ch;i++;
                bool closed=false;
                while(i<source.Length) {
                    if(source[i]=='\\') {i=Math.Min(source.Length,i+2);continue;}
                    if(source[i++]==quote){closed=true;break;}
                }
                if(!closed)throw new InvalidOperationException("Unclosed quoted literal in VM template");
                items.Add(new(source[start..i],false,false,true));continue;
            }
            if(ch=='[' && TryBracket(source,i,out int size,out string endMark)) {
                int end=source.IndexOf(endMark,i+size,StringComparison.Ordinal);
                if(end<0)throw new InvalidOperationException("Unclosed long-bracket literal in VM template");
                i=end+endMark.Length;
                items.Add(new(source[start..i],false,false,true));continue;
            }
            if(IsStart(ch)) {
                while(++i<source.Length && IsPart(source[i])) { }
                items.Add(new(source[start..i],true,false,false));continue;
            }
            if(char.IsAsciiDigit(ch)) {
                if(ch=='0' && i+1<source.Length && (source[i+1]=='x' || source[i+1]=='X')) {
                    i+=2;
                    int digits=i;
                    while(i<source.Length && (char.IsAsciiDigit(source[i]) ||
                          (source[i]>='a'&&source[i]<='f') ||
                          (source[i]>='A'&&source[i]<='F'))) i++;
                    if(i==digits) throw new InvalidOperationException("Malformed hexadecimal literal in VM template");
                } else {
                    i++;
                    while(i<source.Length && char.IsAsciiDigit(source[i]))i++;
                    if(i<source.Length && source[i]=='.' && (i+1>=source.Length || source[i+1]!='.')) {
                        i++;while(i<source.Length && char.IsAsciiDigit(source[i]))i++;
                    }
                    if(i<source.Length && (source[i]=='e' || source[i]=='E')) {
                        int exponent=i++;
                        if(i<source.Length && (source[i]=='+' || source[i]=='-'))i++;
                        int digits=i;
                        while(i<source.Length && char.IsAsciiDigit(source[i]))i++;
                        if(i==digits)i=exponent;
                    }
                }
                items.Add(new(source[start..i],false,true,false));continue;
            }
            if(ch=='.' && i+1<source.Length && source[i+1]=='.') {
                i+=(i+2<source.Length && source[i+2]=='.')?3:2;
            } else if(i+1<source.Length && (source.Substring(i,2) is "==" or "~=" or "<=" or ">=" or "//" or "::")) {
                i+=2;
            } else i++;
            items.Add(new(source[start..i],false,false,false));
        }
        return items;
    }
    private static bool TryBracket(string s,int at,out int length,out string close) {
        length=0;close="";
        if(s[at]!='[')return false;
        int at2=at+1;
        while(at2<s.Length && s[at2]=='=')at2++;
        if(at2==s.Length || s[at2]!='[')return false;
        length=at2-at+1;
        close="]"+new string('=',at2-at-1)+"]";
        return true;
    }
    private static string NewName(HashSet<string> seen) {
        const string first="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        const string rest="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        Span<byte> entropy=stackalloc byte[8];
        while(true) {
            RandomNumberGenerator.Fill(entropy);
            int len=4+entropy[0]%4;
            var letters=new char[len];
            letters[0]=first[entropy[1]%first.Length];
            for(int i=1;i<len;i++)letters[i]=rest[entropy[i+1]%rest.Length];
            var name=new string(letters);
            if(seen.Add(name))return name;
        }
    }
    internal static string ShuffleHandlerRegistrations(string source) {
        const string begin="-- VM_HANDLER_START";
        const string end="-- VM_HANDLER_END";
        int first=source.IndexOf(begin,StringComparison.Ordinal);
        int last=source.IndexOf(end,StringComparison.Ordinal);
        if(first<0 || last<=first) throw new InvalidOperationException("VM handler template markers missing");
        var region=source.Substring(first+begin.Length,last-(first+begin.Length));
        var pattern=new Regex(@"(?ms)^        do\r?\n.*?^        end\r?\n");
        var matches=pattern.Matches(region);
        if(matches.Count<45) throw new InvalidOperationException("VM dispatcher template incomplete");
        var items=matches.Cast<Match>().Select(m=>m.Value).ToArray();
        for(int k=items.Length-1;k>0;k--) {
            int other=RandomNumberGenerator.GetInt32(k+1);
            (items[k],items[other])=(items[other],items[k]);
        }
        var replacement="\n"+string.Concat(items);
        return source[..first]+"\n"+replacement+"\n"+source[(last+end.Length)..];
    }
    // R4 mutates the structure of VM handler installation. All alternatives
    // preserve the same lexical scope and opcode behavior, but change both
    // how functions are declared and how dispatch entries are assigned.
    internal static string RandomizeHandlerShapes(string source) {
        var rx=new Regex(
            @"(?ms)^        do\r?\n          local route=function\(arg\)(?<body>.*?)^          end\r?\n          engine\.handlers\[(?<key>[^\r\n]+)\]=route\r?\n        end",
            RegexOptions.Multiline | RegexOptions.Singleline);
        int count=0;
        string changed=rx.Replace(source,match=>{
            count++;
            int mode=RandomNumberGenerator.GetInt32(3);
            string body=match.Groups["body"].Value;
            string key=match.Groups["key"].Value;
            return mode switch {
                0 => match.Value,
                1 => "        do\n          engine.handlers["+key+"]=function(arg)"+body+"          end\n        end",
                _ => "        do\n          local q="+key+"\n          engine.handlers[q]=function(arg)"+body+"          end\n        end"
            };
        });
        if(count<45)throw new InvalidOperationException("R4 handler polymorphism found fewer than 45 handlers");
        return changed;
    }

    // Shuffle VM-internal record keys per build (and every occurrence of the corresponding
    // identifiers). Leave strings/payload bytes untouched. Tokens() prevents accidentally
    // renaming text inside Lua string literals.
    internal static string RandomizeRuntimeFields(string vm) {
        string[] fields={"handlers","params","constants","code","children","isVararg","entry","vars","parent","opBias","opInv","opField","argField","nextField","macroMode","fastCode","opRoll","storageFamily","instructionCount","integrity","integritySalt"};
        var oldToNew=new Dictionary<string,string>(StringComparer.Ordinal);
        var reserved=new HashSet<string>(fields,StringComparer.Ordinal);
        foreach(var token in Tokens(vm))if(token.Word)reserved.Add(token.Text);
        foreach(string field in fields)oldToNew[field]=NewName(reserved);
        var toks=Tokens(vm);
        var result=new StringBuilder();Lexeme? last=null;
        foreach(var old in toks) {
            var now=old;
            if(now.Word && oldToNew.TryGetValue(now.Text,out string? renamed))
                now=now with { Text=renamed };
            if(last is { } prev && NeedsSpace(prev,now))result.Append(' ');
            result.Append(now.Text);last=now;
        }
        return result.ToString();
    }
    // The public entrypoint is a table-valued expression. The generated function
    // preserves varargs and multiple return values. The binding is immutable on
    // Luau targets only: Lua 5.1 and FiveM cannot parse the const declaration.
    internal static string WrapAsTable(string compactVm,string version,bool luau,string ifBindingMode="off") {
        const string head="return(function(...)";
        const string tail="end)(...)";
        if(!compactVm.StartsWith(head,StringComparison.Ordinal) ||
           !compactVm.EndsWith(tail,StringComparison.Ordinal))
            throw new InvalidOperationException("Compact VM entrypoint changed unexpectedly");
        if(!Regex.IsMatch(version,@"^4\.[3-8]$"))
            throw new ArgumentException("Unrecognized LOT output version",nameof(version));

        var seen=new HashSet<string>(StringComparer.Ordinal);
        foreach(var token in Tokens(compactVm))if(token.Word)seen.Add(token.Text);
        string entry=NewName(seen);
        string markerField=NewName(seen);
        string inner=compactVm[head.Length..^tail.Length];
        string marker="Protected by LOT v"+version+" | https://discord.gg/K4zYKzj5PN";

        string header="-- This file has been protected using LOT "+version+" [https://lotlua.up.railway.app/]\n";
        string table="{"+markerField+"=\""+marker+"\","+
                     entry+"=function(self)return function(...)"+inner+"end end}";
        if(ifBindingMode!="off") {
            if(!luau || version is not ("4.7" or "4.8") || (ifBindingMode!="local" && ifBindingMode!="const"))
                throw new InvalidOperationException("If-bindings beta output requires LOT v4.7+ Luau");
            // A table constructor is always truthy. The binding is scoped to
            // the successful branch, and the VM's original varargs and ALL
            // return values pass through unchanged (including false/nil).
            // No extra function call, no mutation to the VM program itself.
            string bound=NewName(seen);
            return header+"if "+ifBindingMode+" "+bound+"="+table+
                   " then return "+bound+":"+entry+"()(...);end";
        }
        return header+"return("+table+"):"+entry+"()(...);";
    }


    // Luau-only output pass. Promote initialized bindings that are never
    // reassigned to `const`. Mutable VM state intentionally remains `local`.
    // Run this AFTER MinifyAndRename so `const` is never considered by the
    // identifier renamer.
    internal static string PromoteImmutableLocalsToConst(string source) {
        var toks=Tokens(source);
        var declarationNames=new Dictionary<int,List<string>>();
        var declarationNameIndices=new HashSet<int>();
        var declarationCount=new Dictionary<string,int>(StringComparer.Ordinal);
        var writes=new Dictionary<string,int>(StringComparer.Ordinal);

        for(int i=0;i<toks.Count;i++) {
            if(toks[i].Text!="local")continue;

            // local function f(...) ... end
            if(i+2<toks.Count && toks[i+1].Text=="function" && toks[i+2].Word) {
                string name=toks[i+2].Text;
                declarationNames[i]=new List<string>{name};
                declarationNameIndices.Add(i+2);
                declarationCount[name]=declarationCount.GetValueOrDefault(name)+1;
                writes.TryAdd(name,0);
                continue;
            }

            // Only promote initialized simple bindings:
            // local a = ...
            // local a,b = ...
            var names=new List<string>();
            var nameIndices=new List<int>();
            int at=i+1;
            bool valid=true;

            while(at<toks.Count) {
                if(!toks[at].Word) { valid=false;break; }

                names.Add(toks[at].Text);
                nameIndices.Add(at);
                at++;

                if(at<toks.Count && toks[at].Text==",") {
                    at++;
                    continue;
                }

                break;
            }

            if(!valid || names.Count==0 || at>=toks.Count || toks[at].Text!="=")
                continue;

            declarationNames[i]=names;
            foreach(int index in nameIndices)declarationNameIndices.Add(index);

            foreach(string name in names) {
                declarationCount[name]=declarationCount.GetValueOrDefault(name)+1;
                writes.TryAdd(name,0);
            }
        }

        if(declarationNames.Count==0)return source;

        static bool CompoundAssignment(List<Lexeme> tokens,int at) {
            if(at+2>=tokens.Count)return false;
            string op=tokens[at+1].Text;
            return tokens[at+2].Text=="=" &&
                   (op=="+" || op=="-" || op=="*" || op=="/" ||
                    op=="%" || op=="^" || op=="..");
        }

        static bool MultiAssignment(List<Lexeme> tokens,int at) {
            int p=at+1;
            if(p>=tokens.Count || tokens[p].Text!=",")return false;

            while(p<tokens.Count && tokens[p].Text==",") {
                p++;
                if(p>=tokens.Count || !tokens[p].Word)return false;
                p++;
            }

            return p<tokens.Count && tokens[p].Text=="=";
        }

        for(int i=0;i<toks.Count;i++) {
            if(!toks[i].Word || declarationNameIndices.Contains(i))continue;

            string name=toks[i].Text;
            if(!writes.ContainsKey(name))continue;

            bool direct=i+1<toks.Count && toks[i+1].Text=="=";
            bool compound=CompoundAssignment(toks,i);
            bool multi=MultiAssignment(toks,i);

            if(direct || compound || multi)
                writes[name]=writes[name]+1;
        }

        foreach(var declaration in declarationNames) {
            bool safe=true;

            foreach(string name in declaration.Value) {
                if(declarationCount.GetValueOrDefault(name)!=1 ||
                   writes.GetValueOrDefault(name)!=0) {
                    safe=false;
                    break;
                }
            }

            if(safe)
                toks[declaration.Key]=toks[declaration.Key] with {Text="const"};
        }

        var builder=new StringBuilder();
        Lexeme? previous=null;

        foreach(var tok in toks) {
            if(previous is { } prev && NeedsSpace(prev,tok))
                builder.Append(' ');

            builder.Append(tok.Text);
            previous=tok;
        }

        return builder.ToString();
    }

    internal static string MinifyAndRename(string source) {
        var toks=Tokens(source);
        // Variables used in the embedded interpreter, NOT Lua standard library globals.
        // A token is not renamed after ./: or as a named table field.
        var locals=new HashSet<string>("payload alphabet base64 out n i a b c d seed cipher bytes v raw pos u str proto t count tag program globalenv ok env unpacker pack find scope name cell run p captured args stack sp pc push pop ins op arg const key tbl argv fn closure capturedScope result done inputargs entry values m at limit quit cmd q z h off phase salt step tupleMarker ispack first join list tail value trip j count ref refs mode self args2 it vals control iterator closer state bundle engine handlers route returned instruction decoded opcode operand method offset nex inv phase codec frame expected rewoven flags layout profiles profile concealed record cache index state encrypted plain decoded intact validHeader b0 fastHandlers native nativeBodies isolated protoCodecMul protoCodecAdd decodeMasked r s w x y length seen cursor".Split(' '),StringComparer.Ordinal);
        // Colon-method definitions receive an implicit `self` parameter.
        locals.Remove("self");
        var used=new HashSet<string>(locals,StringComparer.Ordinal);
        var map=locals.ToDictionary(n=>n,n=>NewName(used),StringComparer.Ordinal);
        var builder=new StringBuilder();Lexeme? previous=null;
        int braceDepth=0;
        for(int i=0;i<toks.Count;i++) {
            var tok=toks[i];var old=tok.Text;
            if(tok.Word && map.TryGetValue(old,out string? newId)) {
                // Preserve a field access or table constructor key; those are externally fixed.
                string prior=i>0?toks[i-1].Text:"";
                string next=i+1<toks.Count?toks[i+1].Text:"";
                bool tableKey=next=="=" && (prior=="{" || (prior=="," && braceDepth>0));
                if(prior!="."&&prior!=":"&&!tableKey)tok=tok with {Text=newId};
            }
            // Lua 5.1, CfxLua and Roblox Luau all support 0x integer literals.
            // Do not rewrite floating-point numbers or strings/payloads.
            if(tok.Numeric && long.TryParse(tok.Text,out long integer) && integer>=0
                && RandomNumberGenerator.GetInt32(100)<85)
                tok=tok with {Text="0x"+integer.ToString("x",System.Globalization.CultureInfo.InvariantCulture)};
            if(previous is { } prev && NeedsSpace(prev,tok))builder.Append(' ');
            builder.Append(tok.Text);previous=tok;
            if(old=="{")braceDepth++;
            if(old=="}")braceDepth--;
        }
        return builder.ToString();
    }
    private static bool NeedsSpace(Lexeme a,Lexeme b) {
        if(a.Text=="end" && b.Text=="function")return true;
        if(a.Text=="then" && b.Text=="function")return true;
        if(a.Text=="do" && b.Text=="function")return true;
        if((a.Word||a.Numeric)&&(b.Word||b.Numeric))return true;
        if(a.Text=="-"&&b.Text=="-")return true;
        if(a.Text=="."&&b.Text==".")return true;
        if(a.Text=="/"&&b.Text=="/")return true;
        if(a.Text=="[" && (b.Text=="["||b.Text=="="))return true;
        if((a.Text=="="||a.Text=="<"||a.Text==">"||a.Text=="~")&&b.Text=="=")return true;
        if(a.Text==":"&&b.Text==":")return true;
        return false;
    }
}
