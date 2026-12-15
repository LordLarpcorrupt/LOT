using System.Security.Cryptography;
using System.Text;

namespace LuaObfuscationTech;

// Two independent reversible post-Zstd byte layers. The receiver gets the
// parameters in its stub: this is diversification, not secret encryption.
internal static class Vm48PostCodec {
    internal sealed record Result(byte[] Data,string Decoder);
    private sealed record Key(uint Seed,uint Mul,uint Add,int Shift,int Drift,int Odd,int Inverse,int Sign,bool Backward);

    private static int Inverse256(int value) {
        for(int candidate=1;candidate<256;candidate+=2)
            if((candidate*value)%256==1)return candidate;
        throw new InvalidOperationException("Invalid affine byte multiplier");
    }
    private static Key NewKey() {
        int odd=RandomNumberGenerator.GetInt32(1,128)*2+1;
        return new Key(
            BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4)),
            (uint)(RandomNumberGenerator.GetInt32(16385,1048576)|1),
            BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(4)),
            new[]{8,16,24}[RandomNumberGenerator.GetInt32(3)],
            RandomNumberGenerator.GetInt32(1,251),odd,Inverse256(odd),
            RandomNumberGenerator.GetInt32(2)==0 ? 1:-1,
            RandomNumberGenerator.GetInt32(2)==0
        );
    }
    private static byte[] EncodeOne(byte[] input,Key key) {
        var output=new byte[input.Length];
        uint state=key.Seed;
        for(int i=0;i<input.Length;i++) {
            state=unchecked(state*key.Mul+key.Add);
            int mask=(int)(((state>>key.Shift)+(uint)(((long)(i+1)*key.Drift)%256))%256);
            output[i]=unchecked((byte)(input[i]*key.Odd+key.Sign*mask));
        }
        return output;
    }
    private static string DecoderOne(Key k) {
        string m=k.Sign==1?"-":"+";
        string power=(1L<<k.Shift).ToString();
        // Structural diversity: a forward streaming decoder or a reverse
        // fill that precomputes the independent position masks.
        if(!k.Backward)return $$"""
    cipher=(function(v)
        local z={}
        local x={{k.Seed}}
        for i=1,#v do
            x=(x*{{k.Mul}}+{{k.Add}})%4294967296
            local d=(math.floor(x/{{power}})%256+i*{{k.Drift}})%256
            z[i]=string.char(((v:byte(i){{m}}d)*{{k.Inverse}})%256)
        end
        return table.concat(z)
    end)(cipher)
""";
        return $$"""
    cipher=(function(v)
        local c={}
        local u={{k.Seed}}
        for i=1,#v do
            u=(u*{{k.Mul}}+{{k.Add}})%4294967296
            c[i]=(math.floor(u/{{power}})%256+i*{{k.Drift}})%256
        end
        local r={}
        for i=#v,1,-1 do
            r[i]=string.char(((v:byte(i){{m}}c[i])*{{k.Inverse}})%256)
        end
        return table.concat(r)
    end)(cipher)
""";
    }
    internal static Result Encode(byte[] input) {
        var first=NewKey();var second=NewKey();
        byte[] output=EncodeOne(EncodeOne(input,first),second);
        // The second layer is undone first, after Zstd decompression.
        string decoder=DecoderOne(second)+"\n"+DecoderOne(first);
        return new Result(output,decoder);
    }
}
