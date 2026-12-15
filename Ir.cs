using System.Text;

namespace LuaObfuscationTech;

// A deliberately independent instruction set; NO Lua source or Lua bytecode is executed by the VM.
internal enum Op {
    K, Nil, True, False, Get, Def, Set, Pop, Dup, Swap,
    Add, Sub, Mul, Div, Mod, Pow, Neg, Not, Len, Cat,
    Eq, Ne, Lt, Le, Gt, Ge, Jump, JFalse, JTrue,
    Scope, Unscope, Table, Index, Store, Field, Call, Ret, Fn,
    Args, First, Vararg, VarargM, CallM, CallSelf, CallSelfM, PackList, Pick,
    IterInit, IterNext, RefName, RefTable, StoreTargets, LoadRef, TableExpand, IDiv, Native, DefConst, Seal
#if LOT_V47
    , KAdd, KSub, KMul, KDiv, KMod, KPow, KIDiv, KCat, KEq, KNe, KLt, KLe, KGt, KGe
#endif
}
internal readonly record struct Ins(Op Op, int A = 0);
internal sealed class Proto {
    internal readonly List<string> Parameters = new();
    internal bool IsVararg;
    // 0 = standard VM, 1 = JIT predecoded dispatch, 2 = JITMAX prelinked handlers.
    internal int MacroMode;
    internal readonly List<object> Constants = new();
    internal readonly List<Ins> Code = new();
    internal readonly List<Proto> Children = new();
    internal int Const(object c) {
        int idx = Constants.FindIndex(x => x.Equals(c));
        if (idx == -1) { idx = Constants.Count; Constants.Add(c); }
        return idx;
    }
    internal int Emit(Op op, int a = 0) { int at = Code.Count; Code.Add(new(op,a)); return at; }
    internal void Patch(int i, int a) => Code[i] = Code[i] with { A = a };
}
internal static class Packing {
    // The first varint encodes isVararg in bit 0 and an independent layout
    // identifier (1..6) in the higher bits. Layout 0 is the old global
    // mapping used by the independent legacy fixtures.
    private static readonly int[][] Layouts = {
        new[]{1,2,3}, new[]{1,3,2}, new[]{2,1,3},
        new[]{2,3,1}, new[]{3,1,2}, new[]{3,2,1}
    };
    internal static byte[] Pack(Proto p, IReadOnlyDictionary<Op, int> map,int salt,int step,int[] fields,string magic="LOT2", uint codecMul=1664525u, uint codecAdd=1013904223u, bool isolatedCodec=false) {
        if(fields.Length!=3 || fields.OrderBy(x=>x).SequenceEqual(new[]{1,2,3})==false)
            throw new ArgumentException("Fields must be a permutation of 1,2,3",nameof(fields));
        using var ms = new MemoryStream();
        if(magic.Length!=4 || magic.Any(ch=>ch<32 || ch>126))
            throw new ArgumentException("Invalid 4-byte payload signature",nameof(magic));
        ms.Write(Encoding.ASCII.GetBytes(magic));
        WriteProto(ms, p, map,salt,step,fields,codecMul,codecAdd,isolatedCodec);
        return ms.ToArray();
    }
    private static int[] ShuffledLocations(int count) {
        var mapping=Enumerable.Range(0,count).ToArray();
        for(int j=count-1;j>0;j--) {
            int other=System.Security.Cryptography.RandomNumberGenerator.GetInt32(j+1);
            (mapping[j],mapping[other])=(mapping[other],mapping[j]);
        }
        return mapping;
    }
    private static void WriteProto(Stream s, Proto p, IReadOnlyDictionary<Op, int> map,int salt,int step,int[] fields,uint codecMul,uint codecAdd,bool isolatedCodec) {
        int layoutId=System.Security.Cryptography.RandomNumberGenerator.GetInt32(Layouts.Length);
        int[] layout=Layouts[layoutId];
        U(s,(uint)((p.IsVararg?1:0)+2*(layoutId+1)+16*p.MacroMode+(isolatedCodec?64:0)));
        // Independent affine opcode remapping per function. 253=11*23;
        // only choose invertible multipliers in Z/253Z.
        int mul;
        do mul=System.Security.Cryptography.RandomNumberGenerator.GetInt32(2,253);
        while(Gcd(mul,253)!=1);
        int bias=System.Security.Cryptography.RandomNumberGenerator.GetInt32(253);
        int inverse=0;
        for(int candidate=1;candidate<253;candidate++)
            if((candidate*mul)%253==1) { inverse=candidate;break; }
        if(inverse==0)throw new InvalidOperationException("Invalid opcode multiplier");
        U(s,(uint)bias);
        U(s,(uint)inverse);
#if LOT_V47
        int opRoll=System.Security.Cryptography.RandomNumberGenerator.GetInt32(1,253);
        U(s,(uint)opRoll);
#endif
        if(isolatedCodec) {
            codecMul=(uint)(System.Security.Cryptography.RandomNumberGenerator.GetInt32(16385,1048576)|1);
            codecAdd=(uint)System.Security.Cryptography.RandomNumberGenerator.GetInt32(1,1<<28);
            U(s,codecMul);
            U(s,codecAdd);
        }
        U(s, (uint)p.Parameters.Count);
        foreach (var str in p.Parameters) {
            if(isolatedCodec) EncodedString(s,str,codecMul,codecAdd);
            else Str(s,str);
        }
        // Each function's constant pool is separately permuted.
        int[] constantLocations=ShuffledLocations(p.Constants.Count);
        int[] constantBySlot=new int[p.Constants.Count];
        for(int logical=0;logical<constantLocations.Length;logical++)
            constantBySlot[constantLocations[logical]]=logical;
        U(s, (uint)p.Constants.Count);
        foreach(int logical in constantBySlot) {
            var o=p.Constants[logical];
            if (o is string v) { s.WriteByte(3); EncodedString(s,v,codecMul,codecAdd); }
            else if (o is double n) {
                if(isolatedCodec) {
                    s.WriteByte(4);
                    EncodedString(s,n.ToString("R",System.Globalization.CultureInfo.InvariantCulture),codecMul,codecAdd);
                } else {
                    s.WriteByte(2);
                    Str(s,n.ToString("R",System.Globalization.CultureInfo.InvariantCulture));
                }
            }
            else throw new InvalidOperationException("Bad constant " + o);
        }
        // Child prototype IDs are independent of source declaration order.
        int[] childLocations=ShuffledLocations(p.Children.Count);
        int[] childBySlot=new int[p.Children.Count];
        for(int logical=0;logical<childLocations.Length;logical++)
            childBySlot[childLocations[logical]]=logical;
        // Physical instruction order is scrambled independently in each prototype.
        // CFG edges are encoded explicitly, rather than using implicit PC+1.
        int length=p.Code.Count;
        var physical=Enumerable.Range(0,length).ToArray();
        for(int j=length-1;j>0;j--) {
            int other=System.Security.Cryptography.RandomNumberGenerator.GetInt32(j+1);
            (physical[j],physical[other])=(physical[other],physical[j]);
        }
        var logicalBySlot=new int[length];
        for(int logical=0;logical<length;logical++)logicalBySlot[physical[logical]]=logical;
        U(s,(uint)length);
        U(s,(uint)(length>0?physical[0]:0));
        for(int slot=0;slot<length;slot++) {
            int logical=logicalBySlot[slot];
            var ins=p.Code[logical];
            int target=ins.A;
            if(ins.Op is Op.K or Op.Get or Op.Def or Op.DefConst or Op.Seal or Op.Set or Op.Field or Op.RefName
#if LOT_V47
                or Op.KAdd or Op.KSub or Op.KMul or Op.KDiv or Op.KMod or Op.KPow or Op.KIDiv or Op.KCat or Op.KEq or Op.KNe or Op.KLt or Op.KLe or Op.KGt or Op.KGe
#endif
                )
                target=constantLocations[ins.A];
            else if(ins.Op==Op.Fn)target=childLocations[ins.A];
            if(ins.Op==Op.Jump||ins.Op==Op.JFalse||ins.Op==Op.JTrue||ins.Op==Op.IterNext) {
                if(target<0||target>=length)throw new InvalidOperationException($"Invalid jump to {target} for a {length}-instruction function");
                target=physical[target];
            }
            int next=logical+1<length?physical[logical+1]:length;
            uint[] encoded=new uint[3];
            encoded[layout[0]-1]=(uint)((map[ins.Op]*mul+bias+(salt+(slot%253)*step)%253
#if LOT_V47
                + (slot%11)*(slot%11)+opRoll
#endif
                )%253);
            encoded[layout[1]-1]=(uint)target;
            encoded[layout[2]-1]=(uint)next;
            foreach(uint field in encoded)U(s,field);
        }
        U(s,(uint)p.Children.Count);
        foreach (int logical in childBySlot) WriteProto(s, p.Children[logical], map,salt,step,fields,codecMul,codecAdd,isolatedCodec);
    }
    private static int Gcd(int x,int y) {
        while(y!=0) { int r=x%y;x=y;y=r; }
        return x;
    }
    // Per-string masking protects values from plain-text constant extraction
    // after unpacking. It is intentionally NOT a secret-key encryption system.
    private static void EncodedString(Stream s,string value,uint codecMul,uint codecAdd) {
        byte[] bytes=Encoding.UTF8.GetBytes(value);
        // Keep the seed below 2^28; the compact Lua varint reader
        // intentionally accepts at most four bytes per value.
        uint state=(uint)System.Security.Cryptography.RandomNumberGenerator.GetInt32(1,1<<28);
        U(s,state);
        U(s,(uint)bytes.Length);
        foreach(byte character in bytes) {
            state=unchecked(state*codecMul+codecAdd);
            s.WriteByte(unchecked((byte)(character+(byte)(state>>16))));
        }
    }
    private static void Str(Stream s,string v) {
        var bytes = Encoding.UTF8.GetBytes(v);
        U(s,(uint)bytes.Length); s.Write(bytes);
    }
    private static void U(Stream s,uint v) {
        while (v >= 128) { s.WriteByte((byte)((v & 127)|128)); v >>= 7; }
        s.WriteByte((byte)v);
    }
    internal static uint Adler(byte[] b) {
        uint a=1, c=0;
        foreach (byte x in b) { a=(a+x)%65521; c=(c+a)%65521; }
        return c*65536+a;
    }
    internal static byte[] Mask(byte[] b,uint seed,uint codecMul=1664525u,uint codecAdd=1013904223u) {
        var o = new byte[b.Length];
        for (int i=0;i<b.Length;i++) {
            seed = unchecked(seed*codecMul+codecAdd);
            o[i] = unchecked((byte)(b[i] + ((seed>>16)&255)));
        }
        return o;
    }
}
