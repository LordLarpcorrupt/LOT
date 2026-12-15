using System.Security.Cryptography;

namespace LuaObfuscationTech;

/// <summary>
/// Bytecode-level mutations, applied to the compiler's IR before serialization.
/// Jump targets are remapped to the first emitted instruction corresponding to
/// the original target; this includes conditional and generic-for edges.
/// Transformations preserve the VM stack and do not reorder user operations.
/// </summary>
internal static class BytecodeMutator {
    internal static void Mutate(Proto root,string level) {
        if(level is not ("off" or "light" or "normal" or "heavy"))
            throw new ArgumentException("Unknown mutation mode",nameof(level));
        MutateProto(root,level);
    }

    private static void MutateProto(Proto p,string level) {
        foreach(var child in p.Children) MutateProto(child,level);
        if(level=="off" || p.Code.Count==0 || p.MacroMode>0)return;

        var rng=new Random(RandomNumberGenerator.GetInt32(int.MaxValue));
        int padPercent=level switch { "light"=>1, "heavy"=>11, _=>3 };
        int branchPercent=level switch { "light"=>1, "heavy"=>7, _=>2 };
        int rewritePercent=level switch { "light"=>15, "heavy"=>55, _=>25 };
        var old=p.Code.ToArray();
        var result=new List<Ins>(old.Length*2);
        var starts=new int[old.Length];
        var remap=new List<(int location,int oldTarget)>();

        for(int index=0;index<old.Length;index++) {
            starts[index]=result.Count;
            // Reachable junk is stack-neutral; it does not affect scopes or calls.
            if(rng.Next(100)<padPercent) AddNeutral(result,rng);

            // A trampoline jumps over an unreachable stack-neutral instruction
            // island; incoming branches are directed to this trampoline.
            if(rng.Next(100)<branchPercent) {
                int trampoline=result.Count;
                result.Add(new Ins(Op.Jump));
                AddNeutral(result,rng);
                if(rng.Next(2)==0)AddNeutral(result,rng);
                result[trampoline]=new Ins(Op.Jump,result.Count);
            }

            var instruction=old[index];
            if(rng.Next(100)<rewritePercent && TryRewrite(instruction,rng,out var transformed)) {
                foreach(var sub in transformed)Add(sub);
            } else Add(instruction);
        }

        foreach(var (location,oldTarget) in remap) {
            if(oldTarget<0 || oldTarget>=old.Length)
                throw new InvalidOperationException($"Jump target {oldTarget} invalid in mutated prototype of {old.Length} instructions");
            result[location]=result[location] with { A=starts[oldTarget] };
        }
        if(result.Count>1900000)
            throw new InvalidOperationException("Mutations exceed the per-function VM instruction limit; retry --mutations light or off");
        p.Code.Clear();
        p.Code.AddRange(result);

        void Add(Ins instruction) {
            if(instruction.Op is Op.Jump or Op.JTrue or Op.JFalse or Op.IterNext)
                remap.Add((result.Count,instruction.A));
            result.Add(instruction);
        }
    }

    private static void AddNeutral(List<Ins> target,Random rng) {
        switch(rng.Next(4)) {
            case 0: target.Add(new Ins(Op.Nil));break;
            case 1: target.Add(new Ins(Op.True));break;
            case 2: target.Add(new Ins(Op.False));break;
            default:
                target.Add(new Ins(Op.Nil));
                target.Add(new Ins(Op.Not));
                break;
        }
        target.Add(new Ins(Op.Pop));
    }

    private static bool TryRewrite(Ins ins,Random rng,out Ins[] replacement) {
        switch(ins.Op) {
            case Op.True:
                replacement=[new Ins(Op.Nil),new Ins(Op.Not)];return true;
            case Op.False:
                if(rng.Next(2)==0)
                    replacement=[new Ins(Op.True),new Ins(Op.Not)];
                else
                    replacement=[new Ins(Op.Nil),new Ins(Op.Not),new Ins(Op.Not)];
                return true;
            case Op.Ne:
                replacement=[new Ins(Op.Eq),new Ins(Op.Not)];return true;
            case Op.JTrue:
                replacement=[new Ins(Op.Not),new Ins(Op.JFalse,ins.A)];return true;
            case Op.JFalse:
                replacement=[new Ins(Op.Not),new Ins(Op.JTrue,ins.A)];return true;
            case Op.Not:
                replacement=[new Ins(Op.Not),new Ins(Op.Not),new Ins(Op.Not)];return true;
            case Op.Eq:
                replacement=[new Ins(Op.Eq),new Ins(Op.Not),new Ins(Op.Not)];return true;
            case Op.Pop:
                replacement=[new Ins(Op.Dup),new Ins(Op.Pop),new Ins(Op.Pop)];return true;
            case Op.Swap:
                replacement=[new Ins(Op.Swap),new Ins(Op.Swap),new Ins(Op.Swap)];return true;
            default:
                replacement=[];return false;
        }
    }
}
