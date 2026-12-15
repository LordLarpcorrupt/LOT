using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace LuaObfuscationTech;

internal static class Vm47ContainerV2 {
    private const uint RecordMod = 16777213;
    #if LOT_V48
    private const uint Marker = 75; // R6 per-prototype storage families + R5 integrity
#else
    private const uint Marker = 71;
#endif

    private sealed class Reader {
        private readonly byte[] data;
        internal int Position;
        internal Reader(byte[] data, int position=0) { this.data=data; Position=position; }
        internal byte Byte() {
            if(Position>=data.Length) throw new InvalidDataException("VM47 legacy stream truncated");
            return data[Position++];
        }
        internal uint U() {
            uint value=0;int shift=0;
            while(true) {
                byte b=Byte();
                value|=(uint)(b&127)<<shift;
                if((b&128)==0)return value;
                shift+=7;
                if(shift>28)throw new InvalidDataException("VM47 oversized varint");
            }
        }
        internal byte[] S() {
            int length=checked((int)U());
            if(length<0 || Position+length>data.Length)throw new InvalidDataException("VM47 string truncated");
            var output=new byte[length];
            Buffer.BlockCopy(data,Position,output,0,length);
            Position+=length;
            return output;
        }
        internal bool End => Position==data.Length;
    }

    private sealed class Writer {
        private readonly MemoryStream stream=new();
        internal void B(byte value)=>stream.WriteByte(value);
        internal void Raw(byte[] value)=>stream.Write(value,0,value.Length);
        internal void U(uint value) {
            do {
                byte b=(byte)(value&127);
                value>>=7;
                if(value!=0)b|=128;
                stream.WriteByte(b);
            } while(value!=0);
        }
        internal void S(byte[] value) { U((uint)value.Length);Raw(value); }
        internal byte[] Data()=>stream.ToArray();
    }

    private sealed record ConstantValue(bool Number, byte[] Data);
    private sealed record LegacyProto(
        uint Flags,
        uint OpBias,
        uint OpInverse,
        uint OpRoll,
        List<byte[]> Parameters,
        List<ConstantValue> Constants,
        uint Entry,
        List<(uint A,uint B,uint C)> Code,
        List<LegacyProto> Children
    );

    internal static byte[] Repack(byte[] legacyRaw,uint defaultMul,uint defaultAdd,uint opSalt,uint opStep,int[] fields) {
        if(legacyRaw.Length<5)throw new InvalidDataException("VM47 payload is too small");
        var magic=legacyRaw[..4];
        var reader=new Reader(legacyRaw,4);
        var root=ReadLegacyProto(reader,defaultMul,defaultAdd,opSalt,opStep,fields);
        if(!reader.End)throw new InvalidDataException("VM47 legacy payload has trailing data");

        var output=new Writer();
        output.Raw(magic);
        output.U(Marker);
        output.Raw(WriteProto(root));
        return output.Data();
    }

    private static LegacyProto ReadLegacyProto(Reader r,uint defaultMul,uint defaultAdd,uint opSalt,uint opStep,int[] fields) {
        uint flags=r.U();
        uint opBias=r.U();
        uint opInverse=r.U();
        uint opRoll=r.U();

        uint mul=defaultMul,add=defaultAdd;
        bool custom=(flags&64)!=0;
        if(custom) {
            mul=r.U();
            add=r.U();
        }

        int parameterCount=checked((int)r.U());
        if(parameterCount>100000)throw new InvalidDataException("VM47 parameter count is invalid");
        var parameters=new List<byte[]>(parameterCount);
        for(int i=0;i<parameterCount;i++) {
            if(custom)parameters.Add(LegacyDecode(r.U(),r.S(),mul,add));
            else parameters.Add(r.S());
        }

        int constantCount=checked((int)r.U());
        if(constantCount>2000000)throw new InvalidDataException("VM47 constant count is invalid");
        var constants=new List<ConstantValue>(constantCount);
        for(int i=0;i<constantCount;i++) {
            byte tag=r.Byte();
            switch(tag) {
                case 1:
                    constants.Add(new(false,r.S()));
                    break;
                case 2:
                    constants.Add(new(true,r.S()));
                    break;
                case 3:
                    constants.Add(new(false,LegacyDecode(r.U(),r.S(),mul,add)));
                    break;
                case 4:
                    constants.Add(new(true,LegacyDecode(r.U(),r.S(),mul,add)));
                    break;
                default:
                    throw new InvalidDataException("VM47 unknown legacy constant tag "+tag);
            }
        }

        int instructionCount=checked((int)r.U());
        if(instructionCount>3000000)throw new InvalidDataException("VM47 instruction count is invalid");
        uint entry=r.U();

        if(fields is null || fields.Length!=3)
            throw new InvalidDataException("VM47 fallback field map is invalid");

        int[][] layouts = {
            new[]{1,2,3}, new[]{1,3,2}, new[]{2,1,3},
            new[]{2,3,1}, new[]{3,1,2}, new[]{3,2,1}
        };

        int layoutCode=(int)((flags/2)%8);
        int[] layout;
        if(layoutCode==0) layout=fields;
        else if(layoutCode>=1 && layoutCode<=layouts.Length) layout=layouts[layoutCode-1];
        else throw new InvalidDataException("VM47 prototype layout is invalid");

        int opField=layout[0]-1;
        int argField=layout[1]-1;
        int nextField=layout[2]-1;

        if(opField<0 || opField>2 ||
           argField<0 || argField>2 ||
           nextField<0 || nextField>2 ||
           opField==argField ||
           opField==nextField ||
           argField==nextField)
            throw new InvalidDataException("VM47 instruction field permutation is invalid");

        // Normalize physical field locations but intentionally keep the per-prototype
        // affine opcode encoding. Runtime still applies opBias/opInverse/opRoll, so R5
        // does not remove that protection layer. The VM47V2 container then applies its
        // own per-instruction mask/permutation on top.
        var code=new List<(uint,uint,uint)>(instructionCount);

        for(int pc=0;pc<instructionCount;pc++) {
            uint[] row={r.U(),r.U(),r.U()};
            uint encodedOpcode=row[opField];
            uint argument=row[argField];
            uint next=row[nextField];
            code.Add((next,encodedOpcode,argument));
        }

        int childCount=checked((int)r.U());
        if(childCount>100000)throw new InvalidDataException("VM47 child count is invalid");
        var children=new List<LegacyProto>(childCount);
        for(int i=0;i<childCount;i++)
            children.Add(ReadLegacyProto(r,defaultMul,defaultAdd,opSalt,opStep,fields));

        return new(flags,opBias,opInverse,opRoll,parameters,constants,entry,code,children);
    }

    private static byte[] LegacyDecode(uint seed,byte[] input,uint mul,uint add) {
        var output=new byte[input.Length];
        uint state=seed;
        for(int i=0;i<input.Length;i++) {
            state=unchecked(state*mul+add);
            output[i]=unchecked((byte)(input[i]-((state>>16)&255)));
        }
        return output;
    }

    private static byte[] WriteProto(LegacyProto p) {
        uint salt=RandomUInt();
        var sections=new List<(int Kind,byte[] Data)> {
            (0,MetaSection(p)),
            (1,ParameterSection(p,salt)),
            (2,ConstantSection(p,salt)),
            (3,CodeSection(p,salt)),
            (4,ChildrenSection(p))
        };

        for(int i=sections.Count-1;i>0;i--) {
            int other=RandomNumberGenerator.GetInt32(i+1);
            (sections[i],sections[other])=(sections[other],sections[i]);
        }

        var w=new Writer();
        w.U(salt);
        w.U((uint)sections.Count);
        foreach(var section in sections) {
            uint token=SectionToken(salt,section.Kind);
            byte[] encoded=MaskSection(section.Data,salt,section.Kind,true);
            w.U(token);
            w.U((uint)encoded.Length);
            w.Raw(encoded);
            w.U(Digest(section.Data,salt,(uint)section.Kind));
        }
        return w.Data();
    }

    private static byte[] MetaSection(LegacyProto p) {
        var w=new Writer();
#if LOT_V48
        // R6 per-prototype execution storage family. Meta bits 7-8 never
        // overlap the source macro and layout bits (0-5).
        uint storageFamily=(uint)RandomNumberGenerator.GetInt32(3);
        w.U((p.Flags&63u)+(storageFamily*128u));
#else
        w.U(p.Flags&63);
#endif
        w.U(p.OpBias);
        w.U(p.OpInverse);
        w.U(p.OpRoll);
        return w.Data();
    }

    private static byte[] ParameterSection(LegacyProto p,uint salt) {
        var w=new Writer();
        w.U((uint)p.Parameters.Count);
        for(int i=0;i<p.Parameters.Count;i++)WriteRecord(w,false,p.Parameters[i],salt,i);
        return w.Data();
    }

    private static byte[] ConstantSection(LegacyProto p,uint salt) {
        var w=new Writer();
        w.U((uint)p.Constants.Count);
        for(int i=0;i<p.Constants.Count;i++)
            WriteRecord(w,p.Constants[i].Number,p.Constants[i].Data,salt,i);
        return w.Data();
    }

    private static byte[] CodeSection(LegacyProto p,uint salt) {
        var w=new Writer();
#if LOT_V48
        // Instruction masks are selected independently for every prototype.
        // This is a format change, not a secret: the decoder necessarily knows it.
        int maskShape=RandomNumberGenerator.GetInt32(3);
        w.U((uint)maskShape);
#else
        int maskShape=0;
#endif
        w.U((uint)p.Code.Count);
        w.U(p.Entry);
        int[][] permutations = {
            new[]{0,1,2},new[]{0,2,1},new[]{1,0,2},
            new[]{1,2,0},new[]{2,0,1},new[]{2,1,0}
        };

        for(int pc=0;pc<p.Code.Count;pc++) {
            int descriptor=RandomNumberGenerator.GetInt32(12);
            int permIndex=descriptor%6;
            int mode=descriptor/6;
            uint[] original={p.Code[pc].A,p.Code[pc].B,p.Code[pc].C};
            uint[] encoded=new uint[3];
            for(int slot=0;slot<3;slot++) {
                uint mask=InstructionMask(salt,pc,slot,mode,maskShape);
                encoded[slot]=(original[slot]+mask)%RecordMod;
            }
            w.U((uint)descriptor);
            foreach(int slot in permutations[permIndex])w.U(encoded[slot]);
            if((descriptor%3)==0)w.U(RandomUInt()%1000003);
#if LOT_V48
            // R5 keeps one encoded integrity tag per physical instruction.
            uint tag=InstructionTag(salt,pc,original[0],original[1],original[2]);
            w.U((tag+(salt%253u)+(uint)((pc+1)*17L%253L))%253u);
#endif
        }
        return w.Data();
    }

    private static byte[] ChildrenSection(LegacyProto p) {
        var w=new Writer();
        w.U((uint)p.Children.Count);
        foreach(var child in p.Children)w.S(WriteProto(child));
        return w.Data();
    }

    private static void WriteRecord(Writer w,bool number,byte[] plain,uint salt,int index) {
        int mode=RandomNumberGenerator.GetInt32(4);
        uint seed=RandomUInt();
        byte[] encoded=RecordCrypt(plain,salt,index,mode,seed,true);
        w.U(TypeToken(salt,number));
        w.U((uint)mode);
        w.U(seed);
        w.S(encoded);
    }

    private static byte[] RecordCrypt(byte[] input,uint salt,int index,int mode,uint seed,bool encode) {
        byte[] source;
        if(mode==3 && encode){source=input.ToArray();Array.Reverse(source);}
        else source=(byte[])input.Clone();

        var output=new byte[source.Length];
        uint state=seed;
        (uint mul,uint add,int shift,int step)=RecordParameters(mode,salt,index);
        for(int i=0;i<source.Length;i++) {
            state=unchecked(state*mul+add);
            int mask=shift==0?(int)(state%251):(int)((state>>shift)&255);
            int drift=(i*step)%251;
            output[i]=encode
                ? unchecked((byte)(source[i]+mask+drift))
                : unchecked((byte)(source[i]-mask-drift));
        }
        if(mode==3 && !encode)Array.Reverse(output);
        return output;
    }

    private static (uint Mul,uint Add,int Shift,int Step) RecordParameters(int mode,uint salt,int index) {
        uint mix=unchecked(salt+(uint)(index+1)*2654435761u);
        return mode switch {
            0 => (65599u,unchecked(17u+(mix%65521u)),16,1),
            1 => (31337u,unchecked(97u+(mix%32749u)),8,3),
            2 => (131071u,unchecked(193u+(mix%16381u)),0,7),
            _ => (8191u,unchecked(389u+(mix%8191u)),16,11)
        };
    }

    private static uint SectionToken(uint salt,int kind) {
        uint mul=(salt%250)+1;
        uint add=(salt/251)%251;
        return (uint)((((kind+1)*mul+add)%251)+1);
    }

    private static uint TypeToken(uint salt,bool number) {
        int kind=number?13:7;
        return SectionToken(unchecked(salt+0xA53C91E7u),kind);
    }

    private static uint InstructionMask(uint salt,int pc,int slot,int mode,int shape) {
        uint x=unchecked(salt+(uint)(pc+1)*7919u+(uint)(slot+1)*104729u+(uint)mode*130363u);
        x=unchecked(x*65599u+31337u+(uint)(pc+1)*104729u+(uint)(slot+1)*911u+(uint)mode*3571u);
#if LOT_V48
        // All operations are uint32. The Lua decoder mirrors the 2^32 wraps.
        if(shape==1) x=unchecked(x+(uint)(pc+1)*(uint)(slot+1)*41u+9719u);
        else if(shape==2) x=unchecked(x*257u+65521u+(uint)(pc+1)*113u+(uint)slot*97u);
#endif
        return x%RecordMod;
    }

    // This tag protects normalized instruction tuples, not the compressed bytes.
    // The runtime checks it at fetch time on every dispatch. It is an integrity
    // mechanism, not a cryptographic MAC or a secret independent of the client.
    private static uint InstructionTag(uint salt,int pc,uint a,uint b,uint c) {
        uint x=a%253u,y=b%253u,z=c%253u;
        uint k=salt%253u,n=(uint)((pc+1L)%253L);
        uint shape=salt%3u;
        if(shape==1u)
            return (x*19u+y*113u+z*47u+k*7u+n*31u)%253u;
        if(shape==2u)
            return (x*83u+y*23u+z*59u+k*17u+n*11u)%253u;
        return (x*37u+y*71u+z*101u+k*5u+n*13u)%253u;
    }

    private static byte[] MaskSection(byte[] input,uint salt,int kind,bool encode) {
        var output=new byte[input.Length];
        uint state=unchecked(salt+(uint)(kind+1)*0x9E3779B9u);
        uint add=unchecked(911u+(uint)(kind+1)*3571u+(salt%65521u));
        for(int i=0;i<input.Length;i++) {
            state=unchecked(state*65599u+add);
            int mask=(int)((state>>16)&255);
            int drift=(i*(kind+3))%251;
            output[i]=encode
                ? unchecked((byte)(input[i]+mask+drift))
                : unchecked((byte)(input[i]-mask-drift));
        }
        return output;
    }

    private static uint Digest(byte[] data,uint salt,uint kind) {
        uint a=(salt%65520)+1,b=(kind%65520)+1;
#if LOT_V48
        int shape=(int)(salt%3u);
#endif
        for(int i=0;i<data.Length;i++) {
            uint value=data[i];
            uint index=(uint)i;
#if LOT_V48
            if(shape==1) {
                a=(a+value+index%251u)%65521u;
                b=(b+a+((index+1u)*(kind+1u))%251u)%65521u;
            } else if(shape==2) {
                a=(a+value+index%251u+((index+1u)*(kind+3u))%251u)%65521u;
                b=(b+a+(value*(kind+1u))%251u)%65521u;
            } else
#endif
            {
                a=(a+value+index%251u)%65521u;
                b=(b+a)%65521u;
            }
        }
        return (b<<16)|a;
    }

    private static uint RandomUInt() {
        Span<byte> bytes=stackalloc byte[4];
        RandomNumberGenerator.Fill(bytes);
        uint value=BitConverter.ToUInt32(bytes);
        return value==0?1:value;
    }

    internal static string InstallDirectFetch(string vm) {
        const string begin="function engine:@NEXT_METHOD@(offset)";
        const string next="function engine:@INVOKE_METHOD@";

        int start=vm.IndexOf(begin,StringComparison.Ordinal);
        if(start<0)
            throw new InvalidOperationException("VM47 fetch method start marker not found");

        int finish=vm.IndexOf(next,start,StringComparison.Ordinal);
        if(finish<0)
            throw new InvalidOperationException("VM47 invoke method marker not found");

        const string replacement="""
function engine:@NEXT_METHOD@(offset)
    local instruction=p.code[offset] or error("LOT_VM_E_FETCH: invalid instruction pointer",0)
    local decoded=((instruction[2]-((@OP_SALT@+offset*@OP_STEP@)%253)-p.opBias-((offset%11)*(offset%11)+p.opRoll))*p.opInv)%253
    return instruction[1],decoded,instruction[3]
end
""";

        return vm[..start]+"\n"+replacement+"\n"+vm[finish..];
    }

    internal static string InstallParser(string vm) {
        int start=vm.IndexOf("local pos=5",StringComparison.Ordinal);
        if(start<0) {
            start=vm.IndexOf("local pos=(intact and validHeader)",StringComparison.Ordinal);
            if(start<0)throw new InvalidOperationException("Vm47 parser start marker not found");
        }

        const string oldEnd="local program=proto()";
        int finish=vm.IndexOf(oldEnd,start,StringComparison.Ordinal);
        if(finish<0)throw new InvalidOperationException("Vm47 parser end marker not found");
        finish+=oldEnd.Length;

#if LOT_V48
        string parser=MakeR4Parser();
#else
        string parser=LuaParser;
#endif
        return vm[..start]+"\n"+parser+"\n"+vm[finish..];
    }

#if LOT_V48
    private static string MakeR4Parser() {
        string parser=LuaParser;
        const string oldDigest="""
local function digest(data,salt,kind)
    local a=(salt%65520)+1
    local b=(kind%65520)+1
    for i=1,#data do
        a=(a+data:byte(i)+((i-1)%251))%65521
        b=(b+a)%65521
    end
    return b*65536+a
end
""";
        const string newDigest="""
local function digest(data,salt,kind)
    local a=(salt%65520)+1
    local b=(kind%65520)+1
    local shape=salt%3
    for i=1,#data do
        local v=data:byte(i)
        if shape==1 then
            a=(a+v+((i-1)%251))%65521
            b=(b+a+(i*(kind+1))%251)%65521
        elseif shape==2 then
            a=(a+v+((i-1)%251)+(i*(kind+3))%251)%65521
            b=(b+a+(v*(kind+1))%251)%65521
        else
            a=(a+v+((i-1)%251))%65521
            b=(b+a)%65521
        end
    end
    return b*65536+a
end
""";
        if(!parser.Contains(oldDigest,StringComparison.Ordinal))
            throw new InvalidOperationException("R4 section digest patch point missing");
        parser=parser.Replace(oldDigest,newDigest,StringComparison.Ordinal);

        const string oldMask="""
local function insMask(salt,pc,slot,mode)
    local x=(salt+(pc+1)*7919+(slot+1)*104729+mode*130363)%4294967296
    x=(x*65599+31337+(pc+1)*104729+(slot+1)*911+mode*3571)%4294967296
    return x%16777213
end
""";
        const string newMask="""
local function insMask(salt,pc,slot,mode,shape)
    local x=(salt+(pc+1)*7919+(slot+1)*104729+mode*130363)%4294967296
    x=(x*65599+31337+(pc+1)*104729+(slot+1)*911+mode*3571)%4294967296
    if shape==1 then
        x=(x+(pc+1)*(slot+1)*41+9719)%4294967296
    elseif shape==2 then
        x=(x*257+65521+(pc+1)*113+slot*97)%4294967296
    end
    return x%16777213
end
""";
        if(!parser.Contains(oldMask,StringComparison.Ordinal))
            throw new InvalidOperationException("R4 instruction mask patch point missing");
        parser=parser.Replace(oldMask,newMask,StringComparison.Ordinal);

        const string oldCode="""
    local ir=rr(sec[3])
    local count=ru(ir)
    t.entry=ru(ir)
""";
        const string newCode="""
    local ir=rr(sec[3])
    local maskShape=ru(ir)
    if maskShape==nil or maskShape>2 then return nil end
    local count=ru(ir)
    t.entry=ru(ir)
""";
        if(!parser.Contains(oldCode,StringComparison.Ordinal))
            throw new InvalidOperationException("R4 opcode mask shape patch point missing");
        parser=parser.Replace(oldCode,newCode,StringComparison.Ordinal);
        const string oldCall="insMask(salt,pc,slot,mode))";
        if(!parser.Contains(oldCall,StringComparison.Ordinal))
            throw new InvalidOperationException("R4 instruction mask call patch point missing");
        parser=parser.Replace(oldCall,"insMask(salt,pc,slot,mode,maskShape))",StringComparison.Ordinal);

        // R5 dispatch-integrated instruction tags. Read/validate at execution
        // rather than adding a removable all-at-once preflight pass.
        const string protoInit="    local t={params={},constants={},code={},children={}}";
        const string protoIntegrity="    local t={params={},constants={},code={},children={},integrity={},integritySalt=salt}";
        if(!parser.Contains(protoInit,StringComparison.Ordinal))
            throw new InvalidOperationException("R5 prototype integrity patch point missing");
        parser=parser.Replace(protoInit,protoIntegrity,StringComparison.Ordinal);
        const string protoFlags="    t.macroMode=math.floor(flags/16)%4";
        if(!parser.Contains(protoFlags,StringComparison.Ordinal))
            throw new InvalidOperationException("R6 per-prototype storage flag missing");
        parser=parser.Replace(protoFlags,protoFlags+"\n    t.storageFamily=math.floor(flags/128)%3",StringComparison.Ordinal);
        parser=parser.Replace("    t.entry=ru(ir)","    t.entry=ru(ir)\n    t.instructionCount=count",StringComparison.Ordinal);
        const string oldRead="""
        t.code[pc]=row
        if d%3==0 then if ru(ir)==nil then return nil end end
""";
        const string newRead="""
        t.code[pc]=row
        if d%3==0 then if ru(ir)==nil then return nil end end
        local tag=ru(ir)
        if tag==nil or tag>=253 then return nil end
        t.integrity[pc]=tag
""";
        if(!parser.Contains(oldRead,StringComparison.Ordinal))
            throw new InvalidOperationException("R5 instruction tag patch point missing");
        parser=parser.Replace(oldRead,newRead,StringComparison.Ordinal);

        parser=parser.Replace("if ru(rootReader)~=71 then", "if ru(rootReader)~=75 then",StringComparison.Ordinal);
        return parser;
    }
#endif

    private const string LuaParser = """
local pos=5
local function rr(s,p)
    return {s=s,p=p or 1}
end
local function ru(r)
    local v,m=0,1
    while true do
        local b=r.s:byte(r.p)
        if not b then return nil end
        r.p=r.p+1
        v=v+(b%128)*m
        if b<128 then return v end
        m=m*128
        if m>4294967296 then return nil end
    end
end
local function rb(r,n)
    local e=r.p+n-1
    if n<0 or e>#r.s then return nil end
    local v=r.s:sub(r.p,e)
    r.p=e+1
    return v
end
local function rs(r)
    local n=ru(r)
    if not n or n>16777216 then return nil end
    return rb(r,n)
end
local function sectionToken(salt,kind)
    local mul=(salt%250)+1
    local add=math.floor(salt/251)%251
    return (((kind+1)*mul+add)%251)+1
end
local function typeToken(salt,isNumber)
    local x=(salt+2772210151)%4294967296
    local kind=isNumber and 13 or 7
    return sectionToken(x,kind)
end
local function unsection(data,salt,kind)
    local out={}
    local state=(salt+((kind+1)*2654435769))%4294967296
    local add=(911+(kind+1)*3571+(salt%65521))%4294967296
    for i=1,#data do
        state=(state*65599+add)%4294967296
        local mask=math.floor(state/65536)%256
        local drift=((i-1)*(kind+3))%251
        out[i]=string.char((data:byte(i)-mask-drift)%256)
    end
    return table.concat(out)
end
local function digest(data,salt,kind)
    local a=(salt%65520)+1
    local b=(kind%65520)+1
    for i=1,#data do
        a=(a+data:byte(i)+((i-1)%251))%65521
        b=(b+a)%65521
    end
    return b*65536+a
end
local function recordParams(mode,salt,index)
    local mix=(salt+(index+1)*2654435761)%4294967296
    if mode==0 then return 65599,17+(mix%65521),16,1 end
    if mode==1 then return 31337,97+(mix%32749),8,3 end
    if mode==2 then return 131071,193+(mix%16381),0,7 end
    return 8191,389+(mix%8191),16,11
end
local function decodeRecord(rec,salt,index)
    local mode,seed,data=rec[2],rec[3],rec[4]
    local mul,add,shift,step=recordParams(mode,salt,index)
    local state=seed
    local out={}
    for i=1,#data do
        state=(state*mul+add)%4294967296
        local mask
        if shift==0 then mask=state%251 else mask=math.floor(state/(2^shift))%256 end
        local drift=((i-1)*step)%251
        out[i]=string.char((data:byte(i)-mask-drift)%256)
    end
    if mode==3 then
        local rev={}
        for i=#out,1,-1 do rev[#rev+1]=out[i] end
        out=rev
    end
    local value=table.concat(out)
    if rec[1]==typeToken(salt,true) then
        local numberValue=tonumber(value)
        if numberValue==nil then return nil end
        return numberValue
    end
    return value
end
local perms={{1,2,3},{1,3,2},{2,1,3},{2,3,1},{3,1,2},{3,2,1}}
local function insMask(salt,pc,slot,mode)
    local x=(salt+(pc+1)*7919+(slot+1)*104729+mode*130363)%4294967296
    x=(x*65599+31337+(pc+1)*104729+(slot+1)*911+mode*3571)%4294967296
    return x%16777213
end
local function proto(r)
    local salt=ru(r)
    local sectionCount=ru(r)
    if not salt or sectionCount~=5 then return nil end
    local sec={}
    for _=1,sectionCount do
        local token=ru(r)
        local n=ru(r)
        local enc=n and rb(r,n) or nil
        local sig=ru(r)
        if not token or not enc or not sig then return nil end
        local matched=nil
        for kind=0,4 do
            if token==sectionToken(salt,kind) then matched=kind break end
        end
        if matched==nil then return nil end
        local plain=unsection(enc,salt,matched)
        if digest(plain,salt,matched)~=sig then return nil end
        sec[matched]=plain
    end
    for kind=0,4 do if not sec[kind] then return nil end end

    local t={params={},constants={},code={},children={}}
    local m=rr(sec[0])
    local flags=ru(m)
    t.isVararg=flags%2
    t.macroMode=math.floor(flags/16)%4
    t.opBias=ru(m)
    t.opInv=ru(m)
    t.opRoll=ru(m)
    if t.opBias==nil or t.opInv==nil or t.opRoll==nil then return nil end

    local pr=rr(sec[1])
    local pn=ru(pr)
    if not pn or pn>100000 then return nil end
    for i=1,pn do
        local rec={ru(pr),ru(pr),ru(pr),rs(pr)}
        if not rec[4] then return nil end
        t.params[i]=decodeRecord(rec,salt,i-1)
    end

    local cr=rr(sec[2])
    local cn=ru(cr)
    if not cn or cn>2000000 then return nil end
    local records={}
    for i=0,cn-1 do
        local rec={ru(cr),ru(cr),ru(cr),rs(cr)}
        if not rec[4] then return nil end
        records[i]=rec
    end
    t.constants=setmetatable({},{
        __index=function(_,index)
            local rec=records[index]
            if not rec then return nil end
            return decodeRecord(rec,salt,index)
        end
    })

    local ir=rr(sec[3])
    local count=ru(ir)
    t.entry=ru(ir)
    if not count or count>3000000 or t.entry==nil then return nil end
    for pc=0,count-1 do
        local d=ru(ir)
        if d==nil or d>11 then return nil end
        local perm=perms[(d%6)+1]
        local mode=math.floor(d/6)
        local read={ru(ir),ru(ir),ru(ir)}
        if read[1]==nil or read[2]==nil or read[3]==nil then return nil end
        local encoded={}
        for j=1,3 do encoded[perm[j]]=read[j] end
        local row={}
        for slot=0,2 do
            row[slot+1]=(encoded[slot+1]-insMask(salt,pc,slot,mode))%16777213
        end
        t.code[pc]=row
        if d%3==0 then if ru(ir)==nil then return nil end end
    end
    if count==0 then
        if t.entry~=0 then return nil end
    else
        if t.entry>=count then return nil end
        for pc=0,count-1 do
            local row=t.code[pc]
            if not row or row[1]>count then return nil end
        end
    end
    if t.macroMode>=1 then
        t.fastCode={}
        for offset,row in pairs(t.code) do
            local decoded=((row[2]-((@OP_SALT@+offset*@OP_STEP@)%253)-t.opBias-((offset%11)*(offset%11)+t.opRoll))*t.opInv)%253
            t.fastCode[offset]={row[1],decoded,row[3]}
        end
    end

    local ch=rr(sec[4])
    local childCount=ru(ch)
    if not childCount or childCount>100000 then return nil end
    for i=0,childCount-1 do
        local blob=rs(ch)
        if not blob then return nil end
        local child=proto(rr(blob))
        if not child then return nil end
        t.children[i]=child
    end
    return t
end
local rootReader=rr(raw,5)
if ru(rootReader)~=71 then return {n=0} end
local program=proto(rootReader)
if not program then return {n=0} end
""";
}
