using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace LuaObfuscationTech;

internal readonly record struct Token(string Text, string Kind, int Position);

// Intentionally conservative lexer. Unsupported dialect constructs produce an error, NEVER source fallback.
internal static class Lex {
    internal static List<Token> Scan(string src) {
        var ts = new List<Token>();
        int i=0;
        while (i<src.Length) {
            int at=i; char ch=src[i];
            if (char.IsWhiteSpace(ch)) { i++; continue; }
            if (i+1<src.Length && src.Substring(i,2)=="--") {
                if (i+2<src.Length && src[i+2]=='[' && LongOpen(src,i+2,out int open,out string close)) {
                    int end=src.IndexOf(close,i+2+open,StringComparison.Ordinal);
                    if(end<0)throw new Exception($"Unclosed long comment at {i}");
                    i=end+close.Length;continue;
                }
                while(i<src.Length && src[i]!='\n') i++;
                continue;
            }
            if (ch=='[' && LongOpen(src,i,out int markerLength,out string markerClose)) {
                int start=i+markerLength;
                int end=src.IndexOf(markerClose,start,StringComparison.Ordinal);
                if(end<0)throw new Exception($"Unclosed long string at {i}");
                string val=src[start..end];
                if(val.StartsWith("\r\n"))val=val[2..];
                else if(val.StartsWith("\n"))val=val[1..];
                ts.Add(new Token(val,"str",at));i=end+markerClose.Length;continue;
            }
            if (ch=='`') {
                int end=src.IndexOf('`',i+1);
                if(end<0)throw new Exception($"Unclosed FiveM hash at {i}");
                string name=src[(i+1)..end];
                uint hash=Joaat(name);
                ts.Add(new Token(hash.ToString(CultureInfo.InvariantCulture),"num",at));i=end+1;continue;
            }
            if (ch=='"' || ch=='\'') {
                char quote=ch; i++;
                var b=new StringBuilder(); bool closed=false;
                while(i<src.Length) {
                    char c=src[i++];
                    if (c==quote) {closed=true;break;}
                    if(c=='\\') {
                        if (i>=src.Length) throw new Exception("Incomplete string escape");
                        c=src[i++];
                        if (c=='n') b.Append('\n');
                        else if(c=='r') b.Append('\r');
                        else if(c=='t') b.Append('\t');
                        else if(c=='a') b.Append('\a');
                        else if(c=='b') b.Append('\b');
                        else if(c=='f') b.Append('\f');
                        else if(c=='v') b.Append('\v');
                        else if(c=='\n') { /* Lua line continuation */ }
                        else if(c>='0' && c<='9') {
                            int v=c-'0', k=1;
                            while(k<3 && i<src.Length && char.IsAsciiDigit(src[i])) {v=v*10+src[i++]-'0'; k++;}
                            if(v>255) throw new Exception("String byte escape exceeds 255");
                            b.Append((char)v);
                        } else b.Append(c);
                    } else b.Append(c);
                }
                if(!closed) throw new Exception($"Unclosed string at {at}");
                ts.Add(new Token(b.ToString(),"str",at)); continue;
            }
            if (char.IsAsciiDigit(ch) || ch=='.' && i+1<src.Length && char.IsAsciiDigit(src[i+1])) {
                if(ch=='0' && i+1<src.Length && (src[i+1]=='x'||src[i+1]=='X')) {
                    i+=2;
                    while(i<src.Length && Uri.IsHexDigit(src[i]))i++;
                    string hexdigits=src[(at+2)..i];
                    if(hexdigits.Length==0)throw new Exception("Invalid hex integer");
                    ulong parsed=Convert.ToUInt64(hexdigits,16);
                    ts.Add(new Token(parsed.ToString(CultureInfo.InvariantCulture),"num",at));continue;
                }
                i++;
                while(i<src.Length && (char.IsAsciiDigit(src[i])||src[i]=='.' && (i+1>=src.Length||src[i+1]!='.'))) i++;
                if(i<src.Length && (src[i]=='e'||src[i]=='E')) {
                    i++;if(i<src.Length&&(src[i]=='+'||src[i]=='-'))i++;
                    while(i<src.Length&&char.IsAsciiDigit(src[i]))i++;
                }
                ts.Add(new Token(src[at..i],"num",at));continue;
            }
            if(ch=='_'||char.IsAsciiLetter(ch)) {
                i++;
                while(i<src.Length&&(src[i]=='_'||char.IsAsciiLetterOrDigit(src[i])))i++;
                ts.Add(new Token(src[at..i],"id",at));continue;
            }
            if(i+3<=src.Length && src.Substring(i,3)=="..=") {ts.Add(new Token("..=","sym",i));i+=3;continue;}
            if(i+3<=src.Length && src.Substring(i,3)=="...") {ts.Add(new Token("...","sym",i));i+=3;continue;}
            if(i+2<=src.Length && new[]{"+=","-=","*=","/=","%=","^=","//","..="}.Contains(src.Substring(i,2))) {
                // '..=' is handled by the three-character operator case below.
                ts.Add(new Token(src.Substring(i,2),"sym",i));i+=2;continue;
            }
            if(i+2<=src.Length && new[]{"==","~=","<=",">=",".."}.Contains(src.Substring(i,2))) {
                ts.Add(new Token(src.Substring(i,2),"sym",i));i+=2;continue;
            }
            if("+-*/%^#<>=.,:;()[]{}".Contains(ch)) {ts.Add(new Token(ch.ToString(),"sym",i));i++;continue;}
            throw new Exception($"Unsupported lexical feature '{ch}' at offset {at}. The chosen preset accepts only the V2 virtualized subset.");
        }
        ts.Add(new Token("<eof>","eof",src.Length));return ts;
    }
    private static bool LongOpen(string src,int at,out int open,out string close) {
        open=0;close="";
        if(src[at]!='[')return false;
        int j=at+1;while(j<src.Length && src[j]=='=')j++;
        if(j>=src.Length||src[j]!='[')return false;
        open=j-at+1;close="]"+new string('=',j-at-1)+"]";return true;
    }
    private static uint Joaat(string name) {
        uint hash=0;
        foreach(byte c in Encoding.UTF8.GetBytes(name.ToLowerInvariant())) {
            hash=unchecked(hash+c);hash=unchecked(hash+(hash<<10));hash^=hash>>6;
        }
        hash=unchecked(hash+(hash<<3));hash^=hash>>11;
        hash=unchecked(hash+(hash<<15));return hash;
    }
}

internal sealed class Compiler {
    private readonly List<Token> tokens;
    private readonly string originalSource;
    private readonly bool allowLuauConst;
    internal readonly List<string> NativeFunctions = new();
    private readonly List<Proto> parentFunctions = new();
    private static readonly Dictionary<string,int> FunctionMacros = new(StringComparer.Ordinal) {
        ["LOT_NO_VIRTUALIZE"]=0,
        ["LOT_JIT"]=1,
        ["LOT_JITMAX"]=2
    };
    private static readonly HashSet<string> LiteralMacros = new(StringComparer.Ordinal) {
        "LOT_ENCSTR"
    };
    private static readonly HashSet<string> ObfuscatedFlags = new(StringComparer.Ordinal) {
        "LOT_OBFUSCATED"
    };
    // LOT 4.8: lexical variables are encoded as numeric slots. Externals are
    // still resolved by their public Roblox/Lua names; table fields are untouched.
#if LOT_V48
    private const bool IndexedLocals = true;
#else
    private const bool IndexedLocals = false;
#endif
    private static readonly HashSet<int> AllocatedSlots = new();
    private readonly Stack<Dictionary<string, int>> lexicalScopes = new();
    private static int NewSlot() {
        lock(AllocatedSlots) {
            int slot;
            do slot=RandomNumberGenerator.GetInt32(100000, int.MaxValue);
            while(!AllocatedSlots.Add(slot));
            return slot;
        }
    }
    private int DeclareSlot(string name) {
        if(!IndexedLocals)return K(name);
        int slot=NewSlot();
        lexicalScopes.Peek()[name]=slot;
        return K((double)slot);
    }
    private string DeclareParameter(string name) {
        if(!IndexedLocals)return name;
        int slot=NewSlot();
        lexicalScopes.Peek()[name]=slot;
        return slot.ToString(CultureInfo.InvariantCulture);
    }
    private int VariableKey(string name) {
        if(IndexedLocals) {
            int depth=0;
            foreach(var scope in lexicalScopes) {
                if(scope.TryGetValue(name,out int slot)) {
                    // Slot occupies 31 bits, depth lives above it. Values stay
                    // exact in Lua's IEEE-754 number representation for all
                    // realistic lexical depths (<2^21 frames).
                    if(depth>=2097152)throw new InvalidOperationException("Lexical depth overflow");
                    return K((double)((long)depth*2147483648L+slot));
                }
                depth++;
            }
        }
        return K(name);
    }
    private int i;
    private Proto p=new();
    private int depth;
    private Stack<Loop> loops=new();
    private sealed class Loop { internal int Depth;internal int ContinueDepth;internal List<int> Breaks=new();internal List<int> Continues=new(); }
    internal Compiler(string text,bool allowLuauConst=true) {originalSource=text;tokens=Lex.Scan(text);this.allowLuauConst=allowLuauConst;lexicalScopes.Push(new());}
    // Loretta 0.2.x may predate Luau's contextual `const` declaration. Normalize
    // ONLY declaration tokens for its syntax-check pass; the actual compiler
    // handles const as a dedicated immutable VM binding.
    internal static string NormalizeConstForValidation(string text) {
        var tokens=Lex.Scan(text);
        var chars=text.ToCharArray();
        for (int j=0;j+1<tokens.Count;j++) {
            if(tokens[j].Text!="const" || tokens[j].Kind!="id") continue;
            if(j>0 && (tokens[j-1].Text is "local" or "." or ":")) continue;
            bool nextIsDeclaration=tokens[j+1].Text=="function" ||
                (tokens[j+1].Kind=="id" && j+2<tokens.Count && tokens[j+2].Text is "=" or "," or ":");
            if(!nextIsDeclaration)continue;
            "local".AsSpan().CopyTo(chars.AsSpan(tokens[j].Position,5));
        }
        return new string(chars);
    }
    private Token Cur=>tokens[i];
    private string T=>Cur.Text;
    private bool Is(string x)=>T==x;
    private bool Eat(string x) {if(Is(x)){i++;return true;}return false;}
    private void Need(string x) {if(!Eat(x))Fail($"expected '{x}'");}
    private void Fail(string message)=>throw new InvalidOperationException($"{message} at source offset {Cur.Position}, near '{T}'");
    private string Name() { if(Cur.Kind!="id" || Keywords.Contains(T))Fail("expected a name");var v=T;i++;return v;}
    private static readonly HashSet<string> Keywords=new("and break continue do else elseif end false for function if in local nil not or repeat return then true until while".Split(' '));
    private int E(Op op,int arg=0)=>p.Emit(op,arg);
    private int K(object value)=>p.Const(value);
    private int EK(object value)=>E(Op.K,K(value));
    private void Patch(int at)=>p.Patch(at,p.Code.Count);
    private void PatchContinues(Loop loop) {foreach(int at in loop.Continues)Patch(at);}
    private static readonly HashSet<string> CompoundOps=new("+= -= *= /= %= ^= ..=".Split(' '));
    private static Op CompoundOp(string sign)=>sign switch {
        "+="=>Op.Add,"-="=>Op.Sub,"*="=>Op.Mul,"/="=>Op.Div,"%="=>Op.Mod,"^="=>Op.Pow,"..="=>Op.Cat,
        _=>throw new InvalidOperationException("Unknown compound assignment")
    };
    private (int Count,bool Expanded) Expressions() {
        int count=0;bool lastMulti=false;
        do {
            bool expanded=Expression(1,true);count++;
            if(!Is(",")){lastMulti=expanded;break;}
            if(expanded)E(Op.First);Need(",");
        } while(true);
        return (count,lastMulti);
    }
    private void ExpressionBundle() {
        var (count,_)=Expressions();E(Op.PackList,count);
    }
    private bool EndOfBlock=>new[]{"end","else","elseif","until","<eof>"}.Contains(T);

    internal Proto Compile() {
        p.IsVararg=true; // Lua chunks receive ... from the hosting runtime.
        Block("<eof>");Need("<eof>");E(Op.Ret);return p;
    }
    private void Block(params string[] ends) {
        while (!ends.Contains(T)) {
            if(Is("<eof>")) Fail("unexpected EOF inside a block");
            Statement(); Eat(";");
        }
    }
    private void Enter() { E(Op.Scope);depth++;lexicalScopes.Push(new()); }
    private void Leave() { E(Op.Unscope);depth--;lexicalScopes.Pop(); }
    private void Statement() {
        if(Is("local") || Is("const") && tokens[i+1].Kind=="id" && allowLuauConst) {
            bool immutable=Eat("const");
            if(!immutable)Need("local");
            if(Eat("function")) {
                string n=Name();E(Op.Nil);E(Op.Def,DeclareSlot(n));Func(false);E(Op.Set,VariableKey(n));
                if(immutable)E(Op.Seal,VariableKey(n));
                return;
            }
            var names=new List<string>{Name()};while(Eat(","))names.Add(Name());
            if(Eat("="))ExpressionBundle();
            else {if(immutable)Fail("const bindings require initializers");E(Op.PackList,0);}
            // Define AFTER all RHSs evaluate: local a,b = b,a; local x=x.
            for(int n=0;n<names.Count;n++) {
                E(Op.Dup);E(Op.Pick,n+1);E(immutable?Op.DefConst:Op.Def,DeclareSlot(names[n]));
            }
            E(Op.Pop);return;
        }
        if(Eat("function")) {
            var t=Target();bool self=false;
            if(Eat(":")) {
                if(t.IsTable)E(Op.Index);else E(Op.Get,VariableKey(t.Name!));
                EK(Name());t=new Lhs(null,true);self=true;
            }
            Func(self);Store(t);return;
        }
        if(Eat("if")) {If();return;}
        if(Eat("while")) {While();return;}
        if(Eat("for")) {For();return;}
        if(Eat("repeat")) {Repeat();return;}
        if(Eat("do")) {Enter();Block("end");Need("end");Leave();return;}
        if(Eat("break")) {
            if(loops.Count==0)Fail("break outside loop");
            var l=loops.Peek();
            for(int z=depth;z>l.Depth;z--)E(Op.Unscope);
            l.Breaks.Add(E(Op.Jump));return;
        }
        if(Eat("continue")) {
            if(loops.Count==0)Fail("continue outside loop");
            var l=loops.Peek();
            for(int z=depth;z>l.ContinueDepth;z--)E(Op.Unscope);
            l.Continues.Add(E(Op.Jump));return;
        }
        if(Eat("return")) {
            if(!EndOfBlock && !Is(";")) {
                var (count,_)=Expressions();E(Op.Ret,count);
            } else E(Op.Ret);
            return;
        }
        int rewind=i, old=p.Code.Count, oldChildren=p.Children.Count, oldNatives=NativeFunctions.Count;
        if(((Cur.Kind=="id" && !Keywords.Contains(T)) || Is("(")) &&
           !(Cur.Kind=="id" && (FunctionMacros.ContainsKey(T) || LiteralMacros.Contains(T)) && tokens[i+1].Text=="(")) {
            // Assignment targets are evaluated once, left to right, before any RHS.
            // Speculation must also roll back nested functions created by call arguments.
            bool assignable=RefTarget();int targets=1;
            if(!assignable) {
                // A complete ordinary call statement was already lowered.
                // Recompiling it would duplicate inline function compilation,
                // particularly expensive inside the 100-probe Max preset.
                E(Op.Pop);return;
            }
            while(Eat(",")) {
                if(!RefTarget())Fail("expected assignment target");
                targets++;
            }
            if(Eat("=")) {ExpressionBundle();E(Op.StoreTargets,targets);return;}
            if(targets==1 && CompoundOps.Contains(T)) {
                string compound=T;i++;
                E(Op.Dup);E(Op.LoadRef);Expression();E(CompoundOp(compound));
                E(Op.PackList,1);E(Op.StoreTargets,1);return;
            }
        }
        i=rewind;
        p.Code.RemoveRange(old,p.Code.Count-old);
        p.Children.RemoveRange(oldChildren,p.Children.Count-oldChildren);
        NativeFunctions.RemoveRange(oldNatives,NativeFunctions.Count-oldNatives);
        // Loretta has already validated adjacent Lua statements. Lua does not
        // require semicolons between consecutive statements (e.g. f() followed by local x=1).
        Expression();
        E(Op.Pop);
    }
    // Parses a Lua prefix expression into a writable reference. A call result is
    // not writable by itself, but fields/indexes on that result are writable:
    //   Instance.new("UICorner", frame).CornerRadius = UDim.new(0, 8)
    //   factory()[index] = value
    // Intermediate properties are resolved; the FINAL property stays as
    // (table, key) until Op.RefTable converts it into a reference.
    // Returns false for complete call statements; their already-emitted code is kept.
    private bool RefTarget() {
        string? name=null;
        bool loaded=false, pendingIndex=false;
        if(Eat("(")) {Expression();Need(")");loaded=true;}
        else name=Name();

        void LoadBase() {
            if(!loaded) {E(Op.Get,VariableKey(name!));loaded=true;}
            if(pendingIndex) {E(Op.Index);pendingIndex=false;}
        }

        while(true) {
            if(Eat(".")) {
                LoadBase();EK(Name());pendingIndex=true;
            } else if(Eat("[")) {
                LoadBase();Expression();Need("]");pendingIndex=true;
            } else if(Eat(":")) {
                LoadBase();
                string method=Name();
                E(Op.Dup);E(Op.Field,K(method));E(Op.Swap);
                Arguments();E(Op.CallSelf);
            } else if(Is("(")) {
                LoadBase();Arguments();E(Op.Call);
            } else if(Is("{")) {
                LoadBase();Need("{");Table();E(Op.Args,1);E(Op.Call);
            } else if(Cur.Kind=="str") {
                LoadBase();EK(T);i++;E(Op.Args,1);E(Op.Call);
            } else break;
        }
        if(pendingIndex) {E(Op.RefTable);return true;}
        if(loaded)return false; // a standalone call/result cannot be assigned to
        E(Op.RefName,VariableKey(name!));return true;
    }
    private sealed record Lhs(string? Name, bool IsTable);
    private Lhs Target(bool strict=true) {
        if(Cur.Kind!="id" || Keywords.Contains(T)) {if(strict)Fail("expected assignment target");return new Lhs("",false);}
        string n=Name(); bool table=false;
        while(Is(".")||Is("[")) {
            if(!table) {E(Op.Get,VariableKey(n));table=true;}
            if(Eat(".")) {string field=Name();EK(field);}
            else {Need("[");Expression();Need("]");}
            if(Is(".")||Is("["))E(Op.Index);
        }
        return table?new Lhs(null,true):new Lhs(n,false);
    }
    private void Store(Lhs l) {
        if(l.IsTable)E(Op.Store);
        else E(Op.Set,VariableKey(l.Name!));
    }
    private void If() {
        var finals=new List<int>();
        while(true) {
            Expression();Need("then");int fail=E(Op.JFalse);
            Enter();Block("elseif","else","end");Leave();finals.Add(E(Op.Jump));Patch(fail);
            if(!Eat("elseif"))break;
        }
        if(Eat("else")) {Enter();Block("end");Leave();}
        Need("end"); foreach(int j in finals)Patch(j);
    }
    private void While() {
        int at=p.Code.Count;Expression();Need("do");int stop=E(Op.JFalse);
        var loop=new Loop{Depth=depth,ContinueDepth=depth};loops.Push(loop);
        Enter();Block("end");Need("end");Leave();PatchContinues(loop);E(Op.Jump,at);
        Patch(stop);foreach(int br in loop.Breaks)Patch(br);loops.Pop();
    }
    private int hiddenIndex;
    private void For() {
        string variable=Name();
        if(Eat("=")){NumericFor(variable);return;}
        var vars=new List<string>{variable};while(Eat(","))vars.Add(Name());
        Need("in");Enter();ExpressionBundle();E(Op.IterInit);Need("do");
        int head=p.Code.Count;int stop=E(Op.IterNext);
        var loop=new Loop{Depth=depth,ContinueDepth=depth};loops.Push(loop);
        Enter();
        for(int j=0;j<vars.Count;j++) {E(Op.Dup);E(Op.Pick,j+1);E(Op.Def,DeclareSlot(vars[j]));}
        E(Op.Pop);
        Block("end");Need("end");Leave();PatchContinues(loop);E(Op.Jump,head);
        Patch(stop);foreach(int br in loop.Breaks)Patch(br);
        loops.Pop();E(Op.Pop);Leave();
    }
    private void NumericFor(string variable) {
        // Lua resolves the control expressions before introducing its loop variable.
        Enter();
        Expression();Need(",");Expression();
        if(Eat(","))Expression();else EK(1.0);
        string id=(hiddenIndex++).ToString(CultureInfo.InvariantCulture);
        string bound="\u0001lotbound"+id, step="\u0001lotstep"+id;
        E(Op.Def,DeclareSlot(step)); E(Op.Def,DeclareSlot(bound)); E(Op.Def,DeclareSlot(variable));
        Need("do");
        int head=p.Code.Count;
        E(Op.Get,VariableKey(step));EK(0.0);E(Op.Ge);
        int negative=E(Op.JFalse);
        E(Op.Get,VariableKey(variable));E(Op.Get,VariableKey(bound));E(Op.Le);
        int positiveStop=E(Op.JFalse);
        int toBody=E(Op.Jump);
        Patch(negative);
        E(Op.Get,VariableKey(variable));E(Op.Get,VariableKey(bound));E(Op.Ge);
        int negativeStop=E(Op.JFalse);
        Patch(toBody);
        var loop=new Loop{Depth=depth,ContinueDepth=depth};loops.Push(loop);
        Enter();Block("end");Need("end");Leave();PatchContinues(loop);
        E(Op.Get,VariableKey(variable));E(Op.Get,VariableKey(step));E(Op.Add);E(Op.Set,VariableKey(variable));
        E(Op.Jump,head);
        Patch(positiveStop);Patch(negativeStop);
        foreach(int br in loop.Breaks)Patch(br);
        loops.Pop();
        Leave();
    }
    private void Repeat() {
        int head=p.Code.Count;
        var loop=new Loop{Depth=depth,ContinueDepth=depth+1};loops.Push(loop);
        Enter();Block("until");Need("until");PatchContinues(loop);Expression();Leave();E(Op.JFalse,head);
        foreach(int br in loop.Breaks)Patch(br);
        loops.Pop();
    }
    private void Func(bool withSelf) {
        Need("(");
        var parent=p;var child=new Proto();
        lexicalScopes.Push(new());
        if(withSelf)child.Parameters.Add(DeclareParameter("self"));
        if(!Is(")")) {
            if(Eat("..."))child.IsVararg=true;
            else {
                child.Parameters.Add(DeclareParameter(Name()));
                while(Eat(",")) {
                    if(Eat("...")){child.IsVararg=true;break;}
                    child.Parameters.Add(DeclareParameter(Name()));
                }
            }
        }
        Need(")");
        parentFunctions.Add(parent);
        p=child;int prevDepth=depth;depth=0;
        var savedLoops=loops;loops=new Stack<Loop>();
        Block("end");Need("end");E(Op.Ret);
        p=parent;depth=prevDepth;loops=savedLoops;
        lexicalScopes.Pop();
        parentFunctions.RemoveAt(parentFunctions.Count-1);
        int index=p.Children.Count;p.Children.Add(child);E(Op.Fn,index);
    }
    private static readonly Dictionary<string,int> Prec=new(){
        ["or"]=1,["and"]=2,["=="]=3,["~="]=3,["<"]=3,["<="]=3,[">"]=3,[">="]=3,
        [".."]=4,["+"]=5,["-"]=5,["*"]=6,["/"]=6,["//"]=6,["%"]=6,["^"]=8
    };
    private static readonly Dictionary<string,Op> Binary=new(){
        ["=="]=Op.Eq,["~="]=Op.Ne,["<"]=Op.Lt,["<="]=Op.Le,[">"]=Op.Gt,[">="]=Op.Ge,
        [".."]=Op.Cat,["+"]=Op.Add,["-"]=Op.Sub,["*"]=Op.Mul,["/"]=Op.Div,["//"]=Op.IDiv,["%"]=Op.Mod,["^"]=Op.Pow
    };
    // Returns true when the entire expression is an unparenthesized call or ...
    // eligible to expand as the FINAL expression in an expression list.
    private bool Expression(int min=1,bool allowMulti=false) {
        if(Eat("not")) {Expression(7);E(Op.Not);}
        else if(Eat("-")) {Expression(7);E(Op.Neg);}
        else if(Eat("#")) {Expression(7);E(Op.Len);}
        else {
            int last=Atom();
            bool isMulti=last>=0;
            while(Prec.TryGetValue(T,out int prec) && prec>=min) {
                string op=T;i++;isMulti=false;
                if(op=="and"||op=="or") {
                    E(Op.Dup);int j=E(op=="and"?Op.JFalse:Op.JTrue);E(Op.Pop);
                    Expression(prec+1);Patch(j);
                } else {
                    Expression(prec+((op=="^"||op=="..")?0:1));E(Binary[op]);
                }
            }
            if(allowMulti&&isMulti) {
                var ins=p.Code[last];
                p.Code[last]=ins with {Op=ins.Op switch {
                    Op.Call=>Op.CallM, Op.CallSelf=>Op.CallSelfM,
                    Op.Vararg=>Op.VarargM,_=>throw new InvalidOperationException("Invalid multivalue expression")
                }};
                return true;
            }
            return false;
        }
        while(Prec.TryGetValue(T,out int unaryPrec) && unaryPrec>=min) {
            string op=T;i++;
            if(op=="and"||op=="or") {
                E(Op.Dup);int j=E(op=="and"?Op.JFalse:Op.JTrue);E(Op.Pop);
                Expression(unaryPrec+1);Patch(j);
            } else {Expression(unaryPrec+((op=="^"||op=="..")?0:1));E(Binary[op]);}
        }
        return false;
    }
    // -1 means single result, otherwise a final expandable call/vararg opcode location.
    private int Atom() {
        int multi=-1;
        if(Cur.Kind=="num") { if(!double.TryParse(T,NumberStyles.Float,CultureInfo.InvariantCulture,out double n))Fail("invalid number");i++;EK(n); }
        else if(Cur.Kind=="str") {EK(T);i++;}
        else if(Eat("nil"))E(Op.Nil);
        else if(Eat("true"))E(Op.True);
        else if(Eat("false"))E(Op.False);
        else if(Eat("...")) {if(!p.IsVararg)Fail("... outside a vararg function");multi=E(Op.Vararg);}
        else if(Eat("function"))Func(false);
        else if(Eat("if")) {
            var ends=new List<int>();
            while(true) {
                Expression();Need("then");int j=E(Op.JFalse);
                Expression();ends.Add(E(Op.Jump));Patch(j);
                if(!Eat("elseif"))break;
            }
            Need("else");Expression();foreach(int j in ends)Patch(j);
        }
        else if(Eat("{"))Table();
        else if(Eat("(")) {Expression();Need(")");}
        else if(Cur.Kind=="id" && !Keywords.Contains(T) && ObfuscatedFlags.Contains(T)) {i++;E(Op.True);}
        else if(Cur.Kind=="id" && !Keywords.Contains(T) && LiteralMacros.Contains(T) && tokens[i+1].Text=="(") {
            string macro=T;i++;Need("(");
            if(Cur.Kind!="str")Fail(macro+" requires one literal string");
            EK(T);i++;Need(")");
        }
        else if(Cur.Kind=="id" && !Keywords.Contains(T) && FunctionMacros.ContainsKey(T) && tokens[i+1].Text=="(") {
            CompileMacro();
        }
        else if(Cur.Kind=="id" && !Keywords.Contains(T))E(Op.Get,VariableKey(Name()));
        else Fail("expected expression");
        while(true) {
            if(Eat(".")) {E(Op.Field,K(Name()));multi=-1;}
            else if(Eat("[")) {Expression();Need("]");E(Op.Index);multi=-1;}
            else if(Eat(":")) {
                string m=Name();E(Op.Dup);E(Op.Field,K(m));E(Op.Swap);
                Arguments();multi=E(Op.CallSelf);
            }
            else if(Is("(")) {Arguments();multi=E(Op.Call);}
            else if(Is("{")) {Need("{");Table();E(Op.Args,1);multi=E(Op.Call);}
            else if(Cur.Kind=="str") {EK(T);i++;E(Op.Args,1);multi=E(Op.Call);}
            else break;
        }
        return multi;
    }
    private void CompileMacro() {
        string name=T;
        int mode=FunctionMacros[name];
        i++;Need("(");
        if(!Eat("function"))Fail(name+" requires an inline function(...) ... end expression");
        int begin=tokens[i-1].Position;
        Proto owner=p;
        int childrenBefore=owner.Children.Count;
        int nativesBefore=NativeFunctions.Count;
        // Normal parsing enforces the subset supported by LOT's conservative compiler.
        // Native emission uses the original byte-for-byte function expression.
        Func(false);
        int end=tokens[i-1].Position+3;
        Need(")");
        if(owner.Children.Count!=childrenBefore+1 || owner.Code[^1].Op!=Op.Fn)
            throw new InvalidOperationException("Macro function lowering mismatch");
        Proto child=owner.Children[^1];
        if(mode==0) {
            if(NativeFunctions.Count!=nativesBefore)
                Fail("Nested NO_VIRTUALIZE macros are not supported");
            // The original body is emitted unchanged, so compile-time macro calls
            // within it would otherwise remain unresolved at runtime.
            foreach(var token in tokens) {
                if(token.Position<begin || token.Position>=end || token.Kind!="id")continue;
                if(FunctionMacros.ContainsKey(token.Text) || LiteralMacros.Contains(token.Text) || ObfuscatedFlags.Contains(token.Text))
                    Fail("Native function bodies cannot contain other LOT macros");
            }
            var outer=new HashSet<string>(StringComparer.Ordinal);
            AddDeclared(owner,outer);
            foreach(var ancestor in parentFunctions)AddDeclared(ancestor,outer);
            var capture=FindOuterCapture(child,outer,new HashSet<string>(StringComparer.Ordinal));
            if(capture!=null)
                Fail($"{name} captures VM local '{capture}'; native functions with VM upvalues are not supported. Pass values as arguments or use LOT_JIT");
            owner.Children.RemoveAt(childrenBefore);
            int index=NativeFunctions.Count;
            NativeFunctions.Add(originalSource[begin..end]);
            owner.Code[^1]=new Ins(Op.Native,index);
        } else {
            child.MacroMode=mode;
        }
    }
    private static string? SymbolName(Proto proto,Ins instruction) {
        if(instruction.A<0 || instruction.A>=proto.Constants.Count)return null;
        return proto.Constants[instruction.A] switch {
            string name => name,
            double slot => "#"+slot.ToString("R",CultureInfo.InvariantCulture),
            _ => null
        };
    }
    private static void AddDeclared(Proto proto,HashSet<string> output) {
        foreach(var parameter in proto.Parameters) {
            if(IndexedLocals && double.TryParse(parameter,NumberStyles.Float,CultureInfo.InvariantCulture,out _))
                output.Add("#"+parameter);
            else output.Add(parameter);
        }
        foreach(var instruction in proto.Code) {
            if(instruction.Op is not (Op.Def or Op.DefConst))continue;
            string? name=SymbolName(proto,instruction);
            if(name!=null)output.Add(name);
        }
    }
    private static string? FindOuterCapture(Proto proto,HashSet<string> outer,HashSet<string> inherited) {
        var visible=new HashSet<string>(inherited,StringComparer.Ordinal);
        AddDeclared(proto,visible);
        foreach(var instruction in proto.Code) {
            if(instruction.Op is not (Op.Get or Op.Set or Op.RefName))continue;
            string? name=SymbolName(proto,instruction);
            if(name!=null && outer.Contains(name) && !visible.Contains(name))return name;
        }
        foreach(var nested in proto.Children) {
            string? captured=FindOuterCapture(nested,outer,visible);
            if(captured!=null)return captured;
        }
        return null;
    }
    private void Arguments() {
        Need("(");
        if(!Is(")"))ExpressionBundle();else E(Op.PackList,0);
        Need(")");
    }
    private void Table() {
        E(Op.Table);int index=1;
        while(!Eat("}")) {
            E(Op.Dup);bool array=false;
            if(Eat("[")) {Expression();Need("]");Need("=");Expression();}
            else if(Cur.Kind=="id" && tokens[i+1].Text=="=") {string key=Name();Need("=");EK(key);Expression();}
            else {array=true;EK((double)index++);Expression(1,true);}
            bool last=Is("}") || ((Is(",")||Is(";")) && tokens[i+1].Text=="}");
            if(array && last && p.Code.Count>0 && p.Code[^1].Op is Op.CallM or Op.VarargM)E(Op.TableExpand);
            else {
                if(array && p.Code[^1].Op is Op.CallM or Op.VarargM) E(Op.First);
                E(Op.Store);
            }
            if(Eat(",")||Eat(";"))continue;
            Need("}");break;
        }
    }
}
